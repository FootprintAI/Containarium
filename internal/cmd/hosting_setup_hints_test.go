//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/hosting"
)

// #4819: standalone app-deploy hints must point to `containarium token generate`
// rather than `containarium login`, and include a runnable `containarium create`
// command with an SSH key flag.
func TestPrintSetupSummary_StandaloneAppDeployHints(t *testing.T) {
	origDomain := setupDomain
	origSkipSave := skipSaveConfig
	setupDomain = "example.com"
	skipSaveConfig = true
	t.Cleanup(func() {
		setupDomain = origDomain
		skipSaveConfig = origSkipSave
	})

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = origStdout }()

	var buf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(&buf, r)
		done <- copyErr
	}()

	printSetupSummary(&hosting.SetupResult{
		ServerIP:    "203.0.113.10",
		DNSCreated:  true,
		CaddySetup:  true,
		CaddyStatus: "active",
	})
	_ = w.Close()
	os.Stdout = origStdout
	if copyErr := <-done; copyErr != nil {
		t.Fatalf("read captured stdout: %v", copyErr)
	}
	_ = r.Close()

	out := buf.String()
	if strings.Contains(out, "containarium login") {
		t.Errorf("printSetupSummary still suggests `containarium login`:\n%s", out)
	}
	for _, want := range []string{
		"containarium token generate --username <username> --secret-file",
		"containarium create <username> --ssh-key",
		"containarium app deploy myapp --source . --port 3000 --http --server <url> --user <username>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printSetupSummary output missing %q:\n%s", want, out)
		}
	}
}
