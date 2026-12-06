package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// #3978: zap_status wraps the same Client.GetZapConfig the
// `containarium security zap status` CLI uses and returns its typed message.
func TestHandleZapStatus(t *testing.T) {
	var gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"config":{"enabled":true,"interval":"720h0m0s","zapAvailable":true,"zapVersion":"2.15.0"}}`))
	}))
	defer srv.Close()

	out, err := handleZapStatus(NewClient(srv.URL, "tok"), map[string]interface{}{})
	if err != nil {
		t.Fatalf("handleZapStatus: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/v1/zap/config" {
		t.Errorf("request = %s %s, want GET /v1/zap/config", gotMethod, gotPath)
	}
	var got ZapConfig
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not a ZapConfig: %v\n%s", err, out)
	}
	want := ZapConfig{Enabled: true, Interval: "720h0m0s", ZapAvailable: true, ZapVersion: "2.15.0"}
	if got != want {
		t.Errorf("zap_status = %+v, want %+v", got, want)
	}
}

func TestZapStatusToolRegisteredWithReadScope(t *testing.T) {
	server, err := NewServer(&Config{ServerURL: "http://localhost:8080", JWTToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range server.tools {
		if tool.Name == "zap_status" {
			found = true
		}
	}
	if !found {
		t.Fatal("zap_status tool not registered")
	}
	if got := toolScopeAssignments()["zap_status"]; got != auth.ScopeSecurityRead {
		t.Errorf("zap_status scope = %q, want %q", got, auth.ScopeSecurityRead)
	}
}
