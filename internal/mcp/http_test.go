package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/credentials"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

func clearHTTPAmbientEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CONTAINARIUM_JWT_TOKEN", "")
	t.Setenv("CONTAINARIUM_JWT_TOKEN_FILE", "")
	t.Setenv("CONTAINARIUM_DEBUG", "")
}

func newHTTPTestHandler(t *testing.T, daemonURL, allowlist string, logger *log.Logger) *HTTPServer {
	t.Helper()
	cfg := &Config{
		ServerURL: daemonURL,
		MCPTools:  allowlist,
	}
	var (
		h   *HTTPServer
		err error
	)
	if logger == nil {
		h, err = NewHTTPServer(cfg)
	} else {
		h, err = NewHTTPServerWithLogger(cfg, logger)
	}
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	return h
}

func postJSON(t *testing.T, url, token, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func decodeMCPResponse(t *testing.T, resp *http.Response) *MCPResponse {
	t.Helper()
	defer resp.Body.Close()
	var out MCPResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return &out
}

func toolResultText(t *testing.T, resp *MCPResponse) (text string, isError bool) {
	t.Helper()
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Content {
		text += c.Text
	}
	return text, result.IsError
}

func TestHTTP_NoToken_401(t *testing.T) {
	clearHTTPAmbientEnv(t)
	h := newHTTPTestHandler(t, "http://127.0.0.1:1", "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for name, header := range map[string]string{
		"missing":    "",
		"not-bearer": "Basic abc",
		"empty":      "Bearer ",
		"cloud":      "Bearer ctnr_abc.secret",
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

func TestHTTP_InitializeProtocolAndTransport(t *testing.T) {
	clearHTTPAmbientEnv(t)
	h := newHTTPTestHandler(t, "http://127.0.0.1:1", "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp := postJSON(t, srv.URL+"/mcp", "user-token", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	out := decodeMCPResponse(t, resp)
	result, ok := out.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("result = %#v", out.Result)
	}
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion = %v, want 2025-03-26", result["protocolVersion"])
	}

	// Notifications are accepted with 202 and no body.
	notif := postJSON(t, srv.URL+"/mcp", "user-token", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	notifBody, _ := io.ReadAll(notif.Body)
	notif.Body.Close()
	if notif.StatusCode != http.StatusAccepted || len(bytes.TrimSpace(notifBody)) != 0 {
		t.Fatalf("notification status=%d body=%q, want 202 with empty body", notif.StatusCode, notifBody)
	}

	// GET is not supported by this stateless transport.
	getResp, err := http.Get(srv.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResp.StatusCode)
	}
}

func TestHTTP_AmbientToken_RefusesToStart(t *testing.T) {
	cases := []struct {
		name string
		set  func(t *testing.T)
	}{
		{
			name: "token env",
			set: func(t *testing.T) {
				t.Setenv("CONTAINARIUM_JWT_TOKEN", "ambient-token")
			},
		},
		{
			name: "token file env",
			set: func(t *testing.T) {
				t.Setenv("CONTAINARIUM_JWT_TOKEN_FILE", "/tmp/token")
			},
		},
		{
			name: "token in config",
			set: func(t *testing.T) {
				cfg := &Config{ServerURL: "http://127.0.0.1:1", JWTToken: "ambient", MCPTools: "list_containers"}
				if _, err := NewHTTPServer(cfg); err == nil {
					t.Fatal("NewHTTPServer accepted an ambient config token")
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearHTTPAmbientEnv(t)
			tc.set(t)
			if tc.name != "token in config" {
				cfg := &Config{ServerURL: "http://127.0.0.1:1", MCPTools: "list_containers"}
				if _, err := NewHTTPServer(cfg); err == nil {
					t.Fatal("NewHTTPServer accepted an ambient token")
				}
			}
		})
	}

	// HTTP mode also refuses debug and a missing allow-list.
	for name, cfg := range map[string]*Config{
		"debug":    {ServerURL: "http://127.0.0.1:1", MCPTools: "list_containers", Debug: true},
		"no allow": {ServerURL: "http://127.0.0.1:1"},
	} {
		t.Run(name, func(t *testing.T) {
			clearHTTPAmbientEnv(t)
			if _, err := NewHTTPServer(cfg); err == nil {
				t.Fatalf("NewHTTPServer accepted %s config", name)
			}
		})
	}
}

func TestHTTP_NeverReadsCredentialsJSON(t *testing.T) {
	clearHTTPAmbientEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, credentials.DefaultRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	cf := credentials.NewCredentialsFile()
	cf.Set("https://default.example.com", credentials.ServerCreds{Token: "cred-token"})
	cf.DefaultServer = "https://default.example.com"
	if err := credentials.Save(path, cf); err != nil {
		t.Fatal(err)
	}
	cfg := LoadHTTPConfig()
	if cfg.JWTToken != "" || cfg.JWTTokenFile != "" {
		t.Fatalf("LoadHTTPConfig read a token: %+v", cfg)
	}
	cfg.ServerURL = "http://127.0.0.1:1"
	cfg.MCPTools = "list_containers"
	if _, err := NewHTTPServer(cfg); err != nil {
		t.Fatalf("HTTP mode should not depend on credentials.json: %v", err)
	}
}

func TestHTTP_WriteOrSecretTool_RefusesToStart(t *testing.T) {
	clearHTTPAmbientEnv(t)
	for _, allowlist := range []string{
		"delete_container",
		"get_secret",
		"list_containers,delete_container",
		"list_containers,set_secret",
		"tracker_comment",
	} {
		t.Run(allowlist, func(t *testing.T) {
			cfg := &Config{ServerURL: "http://127.0.0.1:1", MCPTools: allowlist}
			if _, err := NewHTTPServer(cfg); err == nil {
				t.Fatalf("NewHTTPServer accepted non-read-only allowlist %q", allowlist)
			}
		})
	}
}

func TestHTTP_ParallelUsersNeverMix(t *testing.T) {
	clearHTTPAmbientEnv(t)
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path != "/v1/containers" {
			http.NotFound(w, r)
			return
		}
		time.Sleep(time.Millisecond)
		_ = json.NewEncoder(w).Encode(ListContainersResponse{
			Containers: []Container{{Name: "box-for-" + token, Username: token, State: "running"}},
			TotalCount: 1,
		})
	}))
	defer daemon.Close()
	h := newHTTPTestHandler(t, daemon.URL, "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	tokens := []string{"user-alpha-token", "user-beta-token"}
	var wg sync.WaitGroup
	errCh := make(chan error, 80)
	for _, token := range tokens {
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func(token string) {
				defer wg.Done()
				body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_containers","arguments":{}}}`
				req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
				if err != nil {
					errCh <- err
					return
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					errCh <- err
					return
				}
				defer resp.Body.Close()
				var out MCPResponse
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
					errCh <- err
					return
				}
				raw, _ := json.Marshal(out.Result)
				var result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				}
				_ = json.Unmarshal(raw, &result)
				if len(result.Content) == 0 {
					errCh <- fmt.Errorf("empty result: %s", raw)
					return
				}
				text := result.Content[0].Text
				if !strings.Contains(text, "box-for-"+token) {
					errCh <- fmt.Errorf("token %q got other user's result %q", token, text)
					return
				}
				other := tokens[0]
				if token == other {
					other = tokens[1]
				}
				if strings.Contains(text, other) {
					errCh <- fmt.Errorf("token %q saw other token %q in result", token, other)
				}
			}(token)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestHTTP_LogHasNoTokenArgsOrResult(t *testing.T) {
	clearHTTPAmbientEnv(t)
	const (
		token  = "SECRET-TOKEN-VALUE"
		argVal = "SECRET-ARG-VALUE"
		resVal = "SECRET-RESULT-VALUE"
	)
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ListContainersResponse{
			Containers: []Container{{Name: resVal, Username: "u", State: "running"}},
			TotalCount: 1,
		})
	}))
	defer daemon.Close()
	var logs bytes.Buffer
	h := newHTTPTestHandler(t, daemon.URL, "list_containers", log.New(&logs, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_containers","arguments":{"username":%q}}}`, argVal)
	resp := postJSON(t, srv.URL+"/mcp", token, body)
	out := decodeMCPResponse(t, resp)
	if out.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", out.Error)
	}
	got := logs.String()
	for _, want := range []string{"method=POST", "tool=\"list_containers\"", "status=200", "duration="} {
		if !strings.Contains(got, want) {
			t.Errorf("log %q missing %q", got, want)
		}
	}
	for _, secret := range []string{token, argVal, resVal} {
		if strings.Contains(got, secret) {
			t.Errorf("log leaked %q: %s", secret, got)
		}
	}
}

func TestHTTP_ToolFailureIsResult(t *testing.T) {
	clearHTTPAmbientEnv(t)
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "daemon exploded", http.StatusInternalServerError)
	}))
	defer daemon.Close()
	h := newHTTPTestHandler(t, daemon.URL, "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp := postJSON(t, srv.URL+"/mcp", "user-token",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_containers","arguments":{}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
	}
	out := decodeMCPResponse(t, resp)
	if out.Error != nil {
		t.Fatalf("tool failure must be a result, not a JSON-RPC error: %+v", out.Error)
	}
	text, isError := toolResultText(t, out)
	if !isError {
		t.Fatalf("result = %#v, want isError: true", out.Result)
	}
	if !strings.Contains(text, "daemon exploded") {
		t.Fatalf("error text %q missing daemon error", text)
	}
	for _, local := range []string{"credentials.json", "CONTAINARIUM_JWT_TOKEN_FILE"} {
		if strings.Contains(text, local) {
			t.Fatalf("error text %q mentions local token source %q", text, local)
		}
	}
}

func TestHTTP_MCPClientListsAndCallsTool(t *testing.T) {
	clearHTTPAmbientEnv(t)
	const token = "client-user-token"
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(ListContainersResponse{
			Containers: []Container{{Name: "client-box", Username: "alice", State: "running"}},
			TotalCount: 1,
		})
	}))
	defer daemon.Close()
	h := newHTTPTestHandler(t, daemon.URL, "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	c, err := client.NewStreamableHttpClient(srv.URL+"/mcp", transport.WithHTTPHeaders(map[string]string{
		"Authorization": "Bearer " + token,
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	initReq := mcp.InitializeRequest{}
	initReq.Params.ProtocolVersion = mcp.ProtocolVersion20250326
	initReq.Params.ClientInfo = mcp.Implementation{Name: "http-test", Version: "1"}
	if _, err := c.Initialize(ctx, initReq); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	tools, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	found := false
	for _, tool := range tools.Tools {
		if tool.Name == "list_containers" {
			found = true
		}
	}
	if !found {
		t.Fatalf("list_containers missing from %d tools", len(tools.Tools))
	}
	callReq := mcp.CallToolRequest{}
	callReq.Params.Name = "list_containers"
	callReq.Params.Arguments = map[string]any{}
	result, err := c.CallTool(ctx, callReq)
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError || len(result.Content) == 0 {
		t.Fatalf("CallTool result = %#v", result)
	}
	textContent, ok := mcp.AsTextContent(result.Content[0])
	if !ok || !strings.Contains(textContent.Text, "client-box") {
		t.Fatalf("CallTool content = %#v", result.Content)
	}
}

func TestHTTP_NormalizeHTTPAddr(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "unset", in: "", want: DefaultHTTPAddr},
		{name: "whitespace", in: "   ", want: DefaultHTTPAddr},
		{name: "empty_host", in: ":8090", want: "127.0.0.1:8090"},
		{name: "bare_port", in: "8090", want: "127.0.0.1:8090"},
		{name: "explicit_loopback", in: "127.0.0.1:9000", want: "127.0.0.1:9000"},
		{name: "explicit_non_loopback", in: "0.0.0.0:9000", want: "0.0.0.0:9000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeHTTPAddr(tc.in); got != tc.want {
				t.Fatalf("normalizeHTTPAddr(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	t.Setenv(EnvMCPHTTPAddr, "")
	if addr, enabled := HTTPListenAddr(); enabled || addr != "" {
		t.Fatalf("HTTPListenAddr() with empty env = (%q, %v), want (\"\", false)", addr, enabled)
	}
	t.Setenv(EnvMCPHTTPAddr, ":9123")
	if addr, enabled := HTTPListenAddr(); !enabled || addr != "127.0.0.1:9123" {
		t.Fatalf("HTTPListenAddr() with :9123 = (%q, %v), want (\"127.0.0.1:9123\", true)", addr, enabled)
	}
}

func TestHTTP_SequentialCallsDoNotLeakConnections(t *testing.T) {
	var openConns atomic.Int64
	var peakConns atomic.Int64
	daemon := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad token"}`))
	}))
	daemon.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			cur := openConns.Add(1)
			for {
				prev := peakConns.Load()
				if cur <= prev || peakConns.CompareAndSwap(prev, cur) {
					break
				}
			}
		case http.StateClosed, http.StateHijacked:
			openConns.Add(-1)
		}
	}
	daemon.Start()
	defer daemon.Close()

	h := newHTTPTestHandler(t, daemon.URL, "list_containers", log.New(io.Discard, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	const calls = 20
	for i := 0; i < calls; i++ {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_containers","arguments":{}}}`
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer bad-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && openConns.Load() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := openConns.Load(); got > 1 {
		t.Fatalf("daemon kept %d open connections after %d sequential calls (peak %d)", got, calls, peakConns.Load())
	}
}

func TestHTTP_LogRedactsUnknownToolName(t *testing.T) {
	var logs bytes.Buffer
	h := newHTTPTestHandler(t, "http://127.0.0.1:1", "list_containers", log.New(&logs, "", 0))
	srv := httptest.NewServer(h)
	defer srv.Close()

	secretName := "secret-token-sent-as-tool-name"
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, secretName)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer user-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	got := logs.String()
	if strings.Contains(got, secretName) {
		t.Fatalf("unknown tool name leaked into logs: %q", got)
	}
	if !strings.Contains(got, "<unknown>") {
		t.Fatalf("expected <unknown> marker in logs, got %q", got)
	}
}

func TestHTTP_Origin(t *testing.T) {
	clearHTTPAmbientEnv(t)
	t.Setenv("CONTAINARIUM_SERVER_URL", "http://127.0.0.1:1")
	t.Setenv(EnvMCPTools, "list_containers")
	for _, addr := range []string{"127.0.0.1:8090", "0.0.0.0:8090"} {
		t.Setenv(EnvMCPHTTPAddr, addr)
		for _, tc := range []struct {
			allowed string
			origins []string
			want    int
		}{
			{"", nil, http.StatusOK},
			{"", []string{"https://example.com"}, http.StatusForbidden},
			{"https://a.example, https://example.com", []string{"https://example.com"}, http.StatusOK},
			{"https://example.com", []string{"https://example.com.evil"}, http.StatusForbidden},
			{"https://example.com", []string{"https://example.com", "https://other.example"}, http.StatusForbidden},
			{"", []string{""}, http.StatusForbidden},
		} {
			t.Setenv(EnvMCPHTTPAllowedOrigins, tc.allowed)
			h, err := NewHTTPServer(LoadHTTPConfig())
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
			req.Header.Set("Authorization", "Bearer user-token")
			req.Header.Set("Content-Type", "application/json")
			for _, origin := range tc.origins {
				req.Header.Add("Origin", origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("%s Origin %q with allow-list %q: got %d, want %d", addr, tc.origins, tc.allowed, rec.Code, tc.want)
			}
		}
	}
}
