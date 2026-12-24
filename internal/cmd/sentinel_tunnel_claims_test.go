//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/spf13/cobra"
)

// TestSentinelTunnelClaimsCmd drives list, bind and release against the
// sentinel's handler behind the admin-secret gate: the commands must sign
// with the admin secret and speak the endpoint's request shapes.
func TestSentinelTunnelClaimsCmd(t *testing.T) {
	const secret = "cli-tunnel-claims-admin-secret-32-bytes!!"
	var mgr sentinel.Manager
	mgr.SetAdminSecret([]byte(secret))
	mgr.InitTunnelClaims(filepath.Join(t.TempDir(), "tunnel-claims.json"), sentinel.TunnelClaimEnforce)
	mux := http.NewServeMux()
	mux.Handle("/sentinel/tunnel-claims", auth.SentinelHMACMiddleware([]byte(secret), mgr.TunnelClaimsHandler()))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	reset := func() {
		sentinelTunnelClaimsURL, sentinelTunnelClaimsSecret = srv.URL, secret
		sentinelTunnelClaimsOwner, sentinelTunnelClaimsSpotID, sentinelTunnelClaimsName = "", "", ""
		sentinelTunnelClaimsSpots, sentinelTunnelClaimsNames, sentinelTunnelClaimsBases = nil, nil, nil
	}
	t.Cleanup(func() { reset(); sentinelTunnelClaimsURL, sentinelTunnelClaimsSecret = "", "" })
	run := func(c *cobra.Command, set func()) (string, error) {
		reset()
		set()
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		err := c.RunE(cmd, nil)
		return out.String(), err
	}

	if _, err := run(sentinelTunnelClaimsBindCmd, func() {
		sentinelTunnelClaimsOwner = "host:h1"
		sentinelTunnelClaimsSpots = []string{"s1"}
		sentinelTunnelClaimsNames = []string{"App.Example.com"}
		sentinelTunnelClaimsBases = []string{"apps.example.com"}
	}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	out, err := run(sentinelTunnelClaimsListCmd, func() {})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{"mode: enforce", "read-only: false", "s1", "app.example.com", "apps.example.com", "host:h1"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output lacks %q:\n%s", want, out)
		}
	}
	out, err = run(sentinelTunnelClaimsReleaseCmd, func() { sentinelTunnelClaimsOwner = "host:h1" })
	if err != nil || !strings.Contains(out, "released 3 binding(s)") {
		t.Fatalf("release: %v\n%s", err, out)
	}
	if _, err := run(sentinelTunnelClaimsReleaseCmd, func() {}); err == nil {
		t.Error("release with no selector must be an error")
	}
	if _, err := run(sentinelTunnelClaimsBindCmd, func() { sentinelTunnelClaimsOwner = "host:h1" }); err == nil {
		t.Error("bind with nothing to bind must be an error")
	}
	if _, err := run(sentinelTunnelClaimsListCmd, func() { sentinelTunnelClaimsSecret = "the-wrong-admin-secret-32-bytes-long!!" }); err == nil {
		t.Error("a request signed with the wrong secret must fail")
	}
}
