package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestDaemonHealthURL(t *testing.T) {
	for name, tc := range map[string]struct {
		config DualServerConfig
		want   string
	}{
		"default":                  {DualServerConfig{EnableREST: true, HTTPPort: 8080}, "http://localhost:8080/health"},
		"another port":             {DualServerConfig{EnableREST: true, HTTPPort: 8090}, "http://localhost:8090/health"},
		"gRPC on one address only": {DualServerConfig{EnableREST: true, HTTPPort: 8090, GRPCAddress: "192.0.2.7"}, "http://localhost:8090/health"},
		"REST off":                 {DualServerConfig{HTTPPort: 8080}, ""},
		"port not known":           {DualServerConfig{EnableREST: true}, ""},
	} {
		if got := daemonHealthURL(&tc.config); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// Both upgrade paths start the watchdog of the new binary with the address of
// the daemon that upgrades, and without one start none.
func TestLaunchWatchdogPassesHealthURL(t *testing.T) {
	const other = "http://localhost:8090/health"
	launch := func(t *testing.T, healthURL string) (args, logged string) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "containariumd")
		writeExecutable(t, bin, "#!/bin/sh\necho \"$*\" >'"+dir+"/args'\n")
		out := captureLogs(t)
		(&AutoUpdater{binaryPath: bin, watchdogHealthURL: healthURL}).launchWatchdog()
		raw, _ := os.ReadFile(filepath.Join(dir, "args"))
		return string(raw), out.String()
	}
	if args, _ := launch(t, other); !strings.Contains(args, "--health-url "+other) {
		t.Errorf("watchdog arguments = %q, want %s", args, other)
	}
	args, logged := launch(t, "")
	if args != "" || !strings.Contains(logged, "WARNING") || !strings.Contains(logged, "rollback on failure will not be available") {
		t.Errorf("no address: watchdog arguments = %q, log = %q", args, logged)
	}
}

func TestGitHubUpgradePassesHealthURL(t *testing.T) {
	stubRunningVersion(t, "0.50.0")
	pointReleasesAt(t, fakeGitHubRelease(t, githubUpgradeBinaryName, okScript).URL)
	passed := make(chan string, 1)
	orig := restartAfterGitHubSwap
	restartAfterGitHubSwap = func(_, healthURL string) { passed <- healthURL }
	t.Cleanup(func() { restartAfterGitHubSwap = orig })

	bin := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, bin, "#!/bin/sh\necho old\n")
	s := &ContainerServer{}
	s.SetBinaryPath(bin)
	s.SetHealthURL("http://localhost:8090/health")
	if _, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{GithubTag: "v0.99.0"}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-passed:
		if got != "http://localhost:8090/health" {
			t.Errorf("health URL = %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the upgrade did not get to the restart")
	}
}

// answering serves body for /health in this process and returns its URL.
func answering(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
	t.Cleanup(srv.Close)
	return srv.URL + "/health"
}

func closedHealthURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(nil)
	srv.Close()
	return srv.URL + "/health"
}

const daemonAnswer = `{"status":"healthy","version":"v0.0.0-test"}`

// The new daemon can serve another port than the replaced one: a good release
// must not be rolled back for it. This test process stands in for the daemon.
func TestWatchdogFindsNewDaemonOnAnotherPort(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		look watchdogLook
		want string
	}{
		"moved": {daemonAnswer, watchdogLook{main: mainInstalled, pid: os.Getpid()}, "new"},
		// Other listeners of the process are not its /health.
		"answers something else": {"ok", watchdogLook{main: mainInstalled, pid: os.Getpid()}, "old"},
		// Only the new daemon may confirm the upgrade.
		"nothing runs": {daemonAnswer, watchdogLook{main: mainNone, pid: os.Getpid()}, "old"},
	} {
		t.Run(name, func(t *testing.T) {
			answering(t, tc.body)
			orig := watchdogMainProcess
			t.Cleanup(func() { watchdogMainProcess = orig })
			watchdogMainProcess = func(string) (watchdogLook, error) { return tc.look, nil }
			bin := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, bin, "new")
			writeExecutable(t, bin+".old", "old")
			if err := RunUpgradeWatchdog(bin, closedHealthURL(t), 300*time.Millisecond, 0, 20*time.Millisecond, true); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(bin); string(got) != tc.want {
				t.Errorf("installed: %q, want %q", got, tc.want)
			}
		})
	}
}

// Switched to --rest=false for the restart: no answer proves nothing.
func TestWatchdogDoesNotJudgeDaemonWithoutREST(t *testing.T) {
	for flag, want := range map[string]string{"--rest=false": "new", "--rest": "old"} {
		t.Run(flag, func(t *testing.T) {
			daemon := exec.Command("sh", "-c", "read x", "daemon", flag) // runs until its stdin closes
			stdin, err := daemon.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := daemon.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stdin.Close(); _ = daemon.Wait() })
			orig := watchdogMainProcess
			t.Cleanup(func() { watchdogMainProcess = orig })
			watchdogMainProcess = func(string) (watchdogLook, error) {
				return watchdogLook{main: mainInstalled, pid: daemon.Process.Pid}, nil
			}
			bin := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, bin, "new")
			writeExecutable(t, bin+".old", "old")
			out := captureLogs(t)
			if err := RunUpgradeWatchdog(bin, closedHealthURL(t), 300*time.Millisecond, 0, 20*time.Millisecond, true); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(bin); string(got) != want {
				t.Errorf("installed: %q, want %q; log %s", got, want, out)
			}
			if want == "new" && !strings.Contains(out.String(), "WARNING") {
				t.Errorf("no warning: %s", out)
			}
		})
	}
}

// A daemon from before #4768 passes port 8080, whatever it serves. The new
// binary's watchdog then finds the address itself.
func TestHandOverFindsRunningDaemonOnAnotherPort(t *testing.T) {
	served := answering(t, daemonAnswer)
	orig := watchdogMainProcess
	t.Cleanup(func() { watchdogMainProcess = orig })
	watchdogMainProcess = func(string) (watchdogLook, error) {
		return watchdogLook{main: mainPrevious, pid: os.Getpid()}, nil
	}
	argsFile := fakeSystemdRun(t, "exit 0")
	if ok, err := HandOverUpgradeWatchdog(filepath.Join(t.TempDir(), "containariumd"), closedHealthURL(t)); !ok || err != nil {
		t.Fatalf("handed over = %v, %v", ok, err)
	}
	u, _ := url.Parse(served)
	args, _ := os.ReadFile(argsFile)
	if want := "http://localhost:" + u.Port() + "/health"; !strings.Contains(string(args), want) {
		t.Errorf("unit does not watch %s:\n%s", want, args)
	}
}

func TestListeningPorts(t *testing.T) {
	var want []int
	for _, addr := range []string{"127.0.0.1:0", ":0"} { // tcp, and tcp6 where there is IPv6
		lis, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lis.Close() }()
		want = append(want, lis.Addr().(*net.TCPAddr).Port)
	}
	got := listeningPorts("/proc", os.Getpid())
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("port %d missing in %v", p, got)
		}
	}
	// Only the process's own sockets, not all of its network namespace.
	if other := listeningPorts("/proc", os.Getppid()); slices.Contains(other, want[0]) {
		t.Errorf("port %d of this process reported for its parent", want[0])
	}
}

func TestRESTSwitchedOff(t *testing.T) {
	proc := t.TempDir()
	for i, tc := range []struct {
		args string
		want bool
	}{
		{"containariumd daemon", false},
		{"containariumd daemon --rest", false},
		{"containariumd daemon --rest=true", false},
		{"containariumd daemon --rest=false --http-port 8080", true},
		{"containariumd daemon --rest --rest=0", true},
		{"containariumd daemon --rest=false --rest", false},
	} {
		dir := filepath.Join(proc, strconv.Itoa(i+1))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.ReplaceAll(tc.args, " ", "\x00")+"\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := restSwitchedOff(proc, i+1); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.args, got, tc.want)
		}
	}
	if restSwitchedOff(proc, 99) {
		t.Error("no such process")
	}
}
