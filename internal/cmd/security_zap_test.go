package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/config"
)

func zapConfigServer(t *testing.T, body string, gotPath *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CONTAINARIUM_SERVER_URL", srv.URL)
	t.Setenv(config.EnvJWTToken, "tok")
	// httptest speaks http://, which the MCP client refuses by default.
	t.Setenv("CONTAINARIUM_MCP_ALLOW_INSECURE", "true")
}

// #3978: `containarium security zap status` reads GetZapConfig and prints the
// install flag and version.
func TestRunSecurityZapStatus(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "not installed",
			body: `{"config":{"enabled":true,"interval":"720h0m0s","zapAvailable":false,"zapVersion":""}}`,
			want: []string{"zap_installed: false", "zap_version: -"},
		},
		{
			name: "installed",
			body: `{"config":{"enabled":true,"interval":"720h0m0s","zapAvailable":true,"zapVersion":"2.15.0"}}`,
			want: []string{"zap_installed: true", "zap_version: 2.15.0"},
		},
		{
			name: "scanner disabled on the daemon",
			body: `{"config":{"enabled":false}}`,
			want: []string{"zap_scanner_enabled: false", "zap_installed: false"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath string
			zapConfigServer(t, tt.body, &gotPath)
			cmd := testCmd()
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			if err := runSecurityZapStatus(cmd, nil); err != nil {
				t.Fatalf("runSecurityZapStatus: %v", err)
			}
			if gotPath != "/v1/zap/config" {
				t.Errorf("request path = %q, want /v1/zap/config", gotPath)
			}
			for _, w := range tt.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("output missing %q:\n%s", w, buf.String())
				}
			}
		})
	}
}

// --json prints the same typed message the MCP zap_status tool returns.
func TestRunSecurityZapStatusJSON(t *testing.T) {
	var gotPath string
	zapConfigServer(t, `{"config":{"enabled":true,"zapAvailable":true,"zapVersion":"2.15.0"}}`, &gotPath)
	old := zapStatusJSONOut
	zapStatusJSONOut = true
	defer func() { zapStatusJSONOut = old }()

	cmd := testCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := runSecurityZapStatus(cmd, nil); err != nil {
		t.Fatalf("runSecurityZapStatus: %v", err)
	}
	for _, w := range []string{`"zapAvailable": true`, `"zapVersion": "2.15.0"`} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("JSON output missing %s:\n%s", w, buf.String())
		}
	}
}
