//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/internal/wafunit"
)

// The daemon converges the WAF unit at start only on a host it was installed
// on: a hand-run or CI daemon must not install system units.
func TestDaemonOwnsWAFUnit(t *testing.T) {
	installed := wafDaemonEnv{
		runtime: server.RuntimeLXC, euid: 0, invocationID: "abc",
		executable: "/usr/local/bin/containariumd", systemd: true,
	}
	for _, tc := range []struct {
		name   string
		change func(*wafDaemonEnv)
		want   bool
	}{
		{name: "installed daemon under systemd", change: func(*wafDaemonEnv) {}, want: true},
		{name: "k8s runtime", change: func(e *wafDaemonEnv) { e.runtime = server.RuntimeK8s }},
		{name: "not root", change: func(e *wafDaemonEnv) { e.euid = 1000 }},
		{name: "not started by a unit", change: func(e *wafDaemonEnv) { e.invocationID = "" }},
		{name: "run from a build directory", change: func(e *wafDaemonEnv) { e.executable = "/tmp/containarium" }},
		{name: "no systemd", change: func(e *wafDaemonEnv) { e.systemd = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := installed
			tc.change(&env)
			if got := daemonOwnsWAFUnit(env); got != tc.want {
				t.Errorf("daemonOwnsWAFUnit(%+v) = %v, want %v", env, got, tc.want)
			}
		})
	}
}

func TestWAFUnitReport(t *testing.T) {
	failed := wafUnitReport(0, errors.New("did not stay active"))
	for _, want := range []string{"WARNING", "refused", "systemctl status " + wafunit.Name, "did not stay active"} {
		if !strings.Contains(failed, want) {
			t.Errorf("failure report lacks %q: %s", want, failed)
		}
	}
	// redeploy-workhorse.sh rolls a deploy back when the daemon's journal has
	// these words; a WAF failure must never do that.
	for _, bad := range []string{"fatal", "panic", "level=error"} {
		if strings.Contains(strings.ToLower(failed), bad) {
			t.Errorf("failure report contains %q, which fails the deploy health gate: %s", bad, failed)
		}
	}
	if got := wafUnitReport(wafunit.Masked, nil); !strings.Contains(got, "masked") || strings.Contains(got, "WARNING") {
		t.Errorf("masked report = %q", got)
	}
	if got := wafUnitReport(wafunit.Restarted, nil); !strings.Contains(got, "reset") {
		t.Errorf("restart report must say connections are reset: %q", got)
	}
}

func TestRemovePinnedPrograms(t *testing.T) {
	root := t.TempDir()
	pins := filepath.Join(root, netpolicyPinDir)
	if err := os.MkdirAll(pins, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pins, "ingress-7"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removePinnedPrograms(root); err != nil {
		t.Fatalf("removePinnedPrograms: %v", err)
	}
	if _, err := os.Stat(pins); !os.IsNotExist(err) {
		t.Errorf("pins still there: %v", err)
	}
	if err := removePinnedPrograms(root); err != nil {
		t.Errorf("nothing pinned is not an error: %v", err)
	}
}

func TestPoolJoinDryRunNamesTheWAFUnit(t *testing.T) {
	defer func(s, p []string, tok string, dry bool, spot string) {
		poolJoinSentinels, poolJoinSentinelPins, poolJoinToken, poolJoinDryRun, poolJoinSpotID = s, p, tok, dry, spot
	}(poolJoinSentinels, poolJoinSentinelPins, poolJoinToken, poolJoinDryRun, poolJoinSpotID)
	poolJoinSentinels = []string{"sentinel.example.com:443"}
	poolJoinSentinelPins = []string{"sha256:" + strings.Repeat("a", 64)}
	poolJoinToken, poolJoinDryRun, poolJoinSpotID = "test-token", true, "node1"

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	out := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	runErr := runPoolJoin(poolJoinCmd, nil)
	os.Stdout = stdout
	_ = w.Close()
	got := <-out
	if runErr != nil {
		t.Fatalf("runPoolJoin: %v", runErr)
	}
	if !strings.Contains(got, wafunit.Name) {
		t.Errorf("dry run does not mention %s:\n%s", wafunit.Name, got)
	}
}
