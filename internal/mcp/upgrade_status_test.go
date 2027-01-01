package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #4824: get_upgrade_status names the peer that runs the upgrade.
func TestGetUpgradeStatus_BackendID(t *testing.T) {
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
	var uri string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri = r.RequestURI
		_, _ = io.WriteString(w, `{"status":"failed","error":"download: no data"}`)
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "test-token")

	for _, tc := range []struct{ id, backend, want string }{
		{"upg-1", "", "/v1/upgrades/upg-1"},
		{"upg-1", "peer-1", "/v1/upgrades/upg-1?backend_id=peer-1"},
		{"upg/1", "peer&1", "/v1/upgrades/upg%2F1?backend_id=peer%261"},
	} {
		out, err := handleGetUpgradeStatus(client, map[string]interface{}{"upgrade_id": tc.id, "backend_id": tc.backend})
		if err != nil {
			t.Fatal(err)
		}
		if uri != tc.want {
			t.Errorf("request = %q, want %q", uri, tc.want)
		}
		if !strings.Contains(out, "download: no data") {
			t.Errorf("output = %q, want the reason in it", out)
		}
	}
}
