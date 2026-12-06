package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/credentials"
)

// fakeJWT builds an unsigned JWT-shaped token with the given exp.
func fakeJWT(t *testing.T, exp time.Time, marker string) string {
	t.Helper()
	b64 := func(v any) string {
		j, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(j)
	}
	return b64(map[string]string{"alg": "none"}) + "." +
		b64(map[string]any{"exp": exp.Unix(), "marker": marker}) + ".sig"
}

// daemon401 is a fake daemon that rejects every request and records the
// bearer tokens it saw.
func daemon401(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		mu.Unlock()
		http.Error(w, "invalid or expired token", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func callListContainers(t *testing.T, cfg *Config) *MCPError {
	t.Helper()
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	resp := s.handleToolsCall(&MCPRequest{JSONRPC: "2.0", ID: 1, Params: map[string]any{"name": "list_containers", "arguments": map[string]any{}}})
	if resp.Error == nil {
		t.Fatalf("expected an error from a 401 daemon, got %+v", resp.Result)
	}
	return resp.Error
}

// A 401 names the source and expiry for each of the three sources and never
// contains a token value.
func TestUnauthorized_NamesSourceAndExpiry(t *testing.T) {
	srv, _ := daemon401(t)
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
	exp := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	tok := fakeJWT(t, exp, "SECRETMARKER")
	home := t.TempDir()
	t.Setenv("HOME", home)

	tokenFile := filepath.Join(home, "tok")
	if err := os.WriteFile(tokenFile, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	credsPath := filepath.Join(home, credentials.DefaultRelPath)
	if err := os.MkdirAll(filepath.Dir(credsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	cf := credentials.NewCredentialsFile()
	cf.Set(srv.URL, credentials.ServerCreds{Token: tok})
	cf.DefaultServer = credentials.NormalizeServer(srv.URL)
	if err := credentials.Save(credsPath, cf); err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct {
		cfg  *Config
		want string
	}{
		"env":         {&Config{ServerURL: srv.URL, JWTToken: tok, TokenSource: TokenSource{Kind: TokenSourceEnv}}, "CONTAINARIUM_JWT_TOKEN (environment"},
		"token file":  {&Config{ServerURL: srv.URL, JWTTokenFile: tokenFile, TokenSource: TokenSource{Kind: TokenSourceFile, Path: tokenFile}}, "CONTAINARIUM_JWT_TOKEN_FILE " + tokenFile},
		"credentials": {&Config{ServerURL: srv.URL, JWTToken: tok, TokenSource: TokenSource{Kind: TokenSourceCredentials, Path: credsPath, Server: credentials.NormalizeServer(srv.URL)}}, "credentials.json entry for " + credentials.NormalizeServer(srv.URL)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := callListContainers(t, tc.cfg)
			for _, field := range []string{e.Message, e.Data} {
				for _, want := range []string{"status 401", tc.want, "expired at " + exp.Format(time.RFC3339), DoctorCommand} {
					if !strings.Contains(field, want) {
						t.Errorf("error %q missing %q", field, want)
					}
				}
				if strings.Contains(field, tok) || strings.Contains(field, "SECRETMARKER") || strings.Contains(field, strings.Split(tok, ".")[1]) {
					t.Errorf("error leaks token material: %q", field)
				}
			}
		})
	}
}

// A non-JWT credential (ctnr_ key) says it carries no expiry instead of lying.
func TestUnauthorized_NoExpiryClaim(t *testing.T) {
	srv, _ := daemon401(t)
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
	e := callListContainers(t, &Config{ServerURL: srv.URL, JWTToken: "ctnr_abc.secretvalue", TokenSource: TokenSource{Kind: TokenSourceEnv}})
	if !strings.Contains(e.Message, "no expiry claim") || strings.Contains(e.Message, "secretvalue") {
		t.Errorf("message = %q", e.Message)
	}
}

// Only 401 is annotated, and the original error stays reachable.
func TestAnnotateAuthError(t *testing.T) {
	now := time.Now()
	e403 := &client.HTTPStatusError{Status: 403, Body: "nope"}
	if got := annotateAuthError(e403, TokenSource{}, nil, now); got != error(e403) {
		t.Errorf("403 was rewritten: %v", got)
	}
	if annotateAuthError(nil, TokenSource{}, nil, now) != nil {
		t.Error("nil error was rewritten")
	}
	got := annotateAuthError(fmt.Errorf("wrap: %w", &client.HTTPStatusError{Status: 401, Body: "x"}), TokenSource{Kind: TokenSourceEnv}, nil, now)
	var se *client.HTTPStatusError
	if !errors.As(got, &se) || se.Status != 401 {
		t.Errorf("errors.As lost the HTTPStatusError: %v", got)
	}
}

// Decision 3: a new `containarium login` takes effect on the next call, no restart.
func TestCredentialsSource_ReReadPerRequest(t *testing.T) {
	srv, seen := daemon401(t)
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
	home := t.TempDir()
	t.Setenv("CONTAINARIUM_JWT_TOKEN", "")
	t.Setenv("CONTAINARIUM_JWT_TOKEN_FILE", "")
	t.Setenv("CONTAINARIUM_SERVER_URL", srv.URL)
	writeCredsFile(t, home, srv.URL, map[string]credentials.ServerCreds{srv.URL: {Token: "old-token"}})

	cfg := LoadConfig()
	if cfg.TokenSource.Kind != TokenSourceCredentials {
		t.Fatalf("source = %+v, want credentials", cfg.TokenSource)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	call := func() {
		s.handleToolsCall(&MCPRequest{ID: 1, Params: map[string]any{"name": "list_containers", "arguments": map[string]any{}}})
	}
	call()
	writeCredsFile(t, home, srv.URL, map[string]credentials.ServerCreds{srv.URL: {Token: "new-token"}}) // login
	call()
	got := seen()
	if len(got) != 2 || got[0] != "old-token" || got[1] != "new-token" {
		t.Errorf("daemon saw %v, want [old-token new-token]", got)
	}
}

// A malformed or entry-less credentials file fails the call with the
// diagnostic; it never silently falls back to another source.
func TestCredentialsSource_BrokenFileFailsLoudly(t *testing.T) {
	srv, seen := daemon401(t)
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
	home := t.TempDir()
	t.Setenv("CONTAINARIUM_JWT_TOKEN", "")
	t.Setenv("CONTAINARIUM_JWT_TOKEN_FILE", "")
	t.Setenv("CONTAINARIUM_SERVER_URL", srv.URL)
	writeCredsFile(t, home, srv.URL, map[string]credentials.ServerCreds{srv.URL: {Token: "tok"}})
	cfg := LoadConfig()
	path := filepath.Join(home, credentials.DefaultRelPath)

	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := callListContainers(t, cfg)
	if !strings.Contains(e.Message, "malformed") || !strings.Contains(e.Message, DoctorCommand) {
		t.Errorf("malformed: message = %q", e.Message)
	}
	if err := os.WriteFile(path, []byte(`{"default_server":"","servers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e = callListContainers(t, cfg)
	if !strings.Contains(e.Message, "no entry for") {
		t.Errorf("missing entry: message = %q", e.Message)
	}
	if got := seen(); len(got) != 0 {
		t.Errorf("a request reached the daemon with a broken credentials file: %v", got)
	}
}

func TestDiagnose(t *testing.T) {
	now := time.Now()
	home := t.TempDir()
	t.Setenv("HOME", home)
	expired := fakeJWT(t, now.Add(-time.Hour), "a")
	fresh := fakeJWT(t, now.Add(time.Hour), "b")
	writeCredsFile(t, home, "https://x.example.com", map[string]credentials.ServerCreds{"https://x.example.com": {Token: fresh}})
	credsPath := filepath.Join(home, credentials.DefaultRelPath)

	// MCP on a stale env token, CLI on a fresh login: the disagreement from the issue.
	d := Diagnose(&Config{ServerURL: "https://x.example.com", JWTToken: expired, TokenSource: TokenSource{Kind: TokenSourceEnv}}, credsPath, now)
	if d.Healthy() || !d.MCP.Expired || d.CLI.Expired || !d.CLI.Present || d.SameCredential {
		t.Errorf("diagnosis = %+v", d)
	}
	// MCP on the credentials file: same credential, healthy.
	d = Diagnose(&Config{ServerURL: "https://x.example.com", TokenSource: TokenSource{Kind: TokenSourceCredentials, Path: credsPath, Server: "https://x.example.com"}}, credsPath, now)
	if !d.Healthy() || !d.SameCredential {
		t.Errorf("diagnosis = %+v", d)
	}
	// No token at all.
	if d = Diagnose(&Config{ServerURL: "https://x.example.com"}, credsPath, now); d.Healthy() || d.MCP.Error == "" {
		t.Errorf("diagnosis = %+v", d)
	}
}
