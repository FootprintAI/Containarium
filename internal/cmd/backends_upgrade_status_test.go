package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRunBackendsUpgradeStatus(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr string
		wantOut             []string
	}{
		{"failed", `{"status":"failed","currentVersion":"0.1.0","targetVersion":"v0.2.0","error":"download: no data\u001b[31m"}`,
			`upgrade failed: download: no data\x1b[31m`, []string{"Upgrade upg-1: failed", "from version: 0.1.0", "to version:   v0.2.0"}},
		{"in progress", `{"status":"in_progress"}`, "", []string{"Upgrade upg-1: in_progress"}},
		{"unknown", `{"status":"unknown","currentVersion":"0.2.0"}`, "", []string{"running now: 0.2.0", "backends versions"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var path string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path = r.URL.Path
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			origServer, origToken := serverAddr, authToken
			t.Cleanup(func() { serverAddr, authToken = origServer, origToken })
			serverAddr, authToken = srv.URL, ""

			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			err := runBackendsUpgradeStatus(cmd, []string{"upg-1"})
			if path != "/v1/upgrades/upg-1" {
				t.Errorf("path = %q", path)
			}
			if got := errText(err); got != tc.wantErr {
				t.Errorf("error = %q, want %q", got, tc.wantErr)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output = %q, want %q in it", out.String(), want)
				}
			}
		})
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The hint names a job this daemon can answer for, so not one on a peer.
func TestRunBackendsUpgrade_StatusHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"upgradeId":"upg-1","status":"in_progress"}`))
	}))
	defer srv.Close()
	origServer, origToken := serverAddr, authToken
	t.Cleanup(func() { serverAddr, authToken = origServer, origToken })
	serverAddr, authToken = srv.URL, ""

	for _, args := range [][]string{nil, {"peer-1"}} {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runBackendsUpgrade(cmd, args); err != nil {
			t.Fatal(err)
		}
		if got, want := strings.Contains(out.String(), "upgrade-status upg-1"), args == nil; got != want {
			t.Errorf("args %v: hint shown = %v, want %v: %q", args, got, want, out.String())
		}
	}
}

func TestBackendsUpgradeHintsKeepServerFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"upgradeId":"upg-1","status":"in_progress"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"unknown"}`))
	}))
	defer srv.Close()
	origServer, origToken := serverAddr, authToken
	t.Cleanup(func() { serverAddr, authToken = origServer, origToken })
	authToken = ""

	for _, tc := range []struct {
		name string
		run  func(*cobra.Command) error
		hint string
	}{
		{"upgrade", func(c *cobra.Command) error { return runBackendsUpgrade(c, nil) }, "containarium backends upgrade-status upg-1"},
		{"upgrade-status", func(c *cobra.Command) error { return runBackendsUpgradeStatus(c, []string{"upg-1"}) }, "containarium backends versions"},
	} {
		for _, withFlag := range []bool{true, false} {
			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			cmd.Flags().StringVar(&serverAddr, "server", srv.URL, "")
			want := tc.hint + "\n"
			if withFlag {
				if err := cmd.Flags().Set("server", srv.URL); err != nil {
					t.Fatal(err)
				}
				want = tc.hint + " --server '" + srv.URL + "'\n"
			}
			if err := tc.run(cmd); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s, --server given = %v: want %q in %q", tc.name, withFlag, want, out.String())
			}
		}
	}
}
