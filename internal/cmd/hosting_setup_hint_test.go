//go:build !containarium_client

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/hosting"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/pflag"
)

// The `app deploy` command printed after hosting setup runs as printed once
// the server URL and user name are filled in (#4777).
func TestHostingSetupDeployHintRunsAsPrinted(t *testing.T) {
	f := &fakeAppService{}
	serveAppsREST(t, f, "alice", "user")
	url := serverAddr
	// Only the printed flags may pick the transport, server and user.
	serverAddr, httpMode, deployUsername = "", false, ""
	deploySource, deployPort, deploySubdomain, deployEnvVars = "", 0, "", nil

	out := captureStdout(t, func() { printSetupSummary(&hosting.SetupResult{}) })
	var hint string
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); strings.HasPrefix(s, "containarium app deploy ") {
			hint = s
		}
	}
	if hint == "" {
		t.Fatalf("no app deploy command in:\n%s", out)
	}
	hint = strings.NewReplacer("<url>", url, "<username>", "alice").Replace(hint)

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(src)
	rootCmd.SetArgs(strings.Fields(hint)[1:])
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		unchange := func(fl *pflag.Flag) { fl.Changed = false }
		rootCmd.PersistentFlags().VisitAll(unchange)
		appDeployCmd.Flags().VisitAll(unchange)
	})

	var err error
	captureStdout(t, func() { err = rootCmd.Execute() })
	if err != nil {
		t.Fatalf("%q: %v", hint, err)
	}
	if len(f.got) != 1 {
		t.Fatalf("service saw %d requests, want 1", len(f.got))
	}
	req, ok := f.got[0].(*pb.DeployAppRequest)
	if !ok || req.Username != "alice" || req.AppName != "myapp" || req.Port != 3000 {
		t.Errorf("request = %v", f.got[0])
	}
}
