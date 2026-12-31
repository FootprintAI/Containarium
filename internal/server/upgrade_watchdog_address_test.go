package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
		rest bool
		port int
		want string
	}{
		"default":        {true, 8080, "http://localhost:8080/health"},
		"another port":   {true, 8090, "http://localhost:8090/health"},
		"REST off":       {false, 8080, ""},
		"port not known": {true, 0, ""},
	} {
		if got := daemonHealthURL(tc.rest, tc.port); got != tc.want {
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

const standInDaemonEnv = "WATCHDOG_TEST_DAEMON_ANSWERS"

// A process of its own stands in for the daemon: the watchdog asks every port
// the process listens on, and this one has servers of other tests.
func init() {
	body, ok := os.LookupEnv(standInDaemonEnv)
	if !ok {
		return
	}
	lis, err := net.Listen("tcp", ":0")
	if err != nil {
		panic(err)
	}
	go func() {
		_ = http.Serve(lis, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })) // #nosec G114 -- test
	}()
	fmt.Println(lis.Addr().(*net.TCPAddr).Port)
	_, _ = io.Copy(io.Discard, os.Stdin) // until the test closes it
	os.Exit(0)
}

// standInDaemon runs a process that answers every request with body.
func standInDaemon(t *testing.T, body string) (pid, port int) {
	t.Helper()
	daemon := exec.Command(os.Args[0]) // #nosec G204 -- this test binary
	daemon.Env = append(os.Environ(), standInDaemonEnv+"="+body)
	stdin, err := daemon.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = daemon.Wait() })
	if _, err := fmt.Fscan(stdout, &port); err != nil {
		t.Fatal(err)
	}
	return daemon.Process.Pid, port
}

func closedHealthURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(nil)
	srv.Close()
	return srv.URL + "/health"
}

const daemonAnswer = `{"status":"healthy","version":"v0.0.0-test"}`

// The new daemon can serve another port than the replaced one: a good release
// must not be rolled back for it. Another program can hold the passed port: a
// bad release must not be kept for its answer.
func TestWatchdogJudgesNewDaemonByItsPorts(t *testing.T) {
	const noPID = 1 << 30 // above the highest process ID, so /proc has nothing on it
	for name, tc := range map[string]struct {
		body    string // what the daemon answers, on another port than the passed one
		foreign bool   // another program answers 200 at the passed address
		main    watchdogMain
		pid     int // 0: the daemon's
		want    string
	}{
		"moved":                      {body: daemonAnswer, main: mainInstalled, want: "new"},
		"moved, other program there": {body: daemonAnswer, foreign: true, main: mainInstalled, want: "new"},
		// Other listeners of the process are not its /health.
		"answers something else": {body: "ok", main: mainInstalled, want: "old"},
		"only another program":   {body: "ok", foreign: true, main: mainInstalled, want: "old"},
		// Only the new daemon may confirm the upgrade.
		"nothing runs": {body: daemonAnswer, main: mainNone, want: "old"},
		// Without a view of its ports the passed address decides, as ever.
		"ports not readable": {body: daemonAnswer, foreign: true, main: mainInstalled, pid: noPID, want: "new"},
	} {
		t.Run(name, func(t *testing.T) {
			pid, _ := standInDaemon(t, tc.body)
			if tc.pid != 0 {
				pid = tc.pid
			}
			passed := closedHealthURL(t)
			if tc.foreign {
				passed = healthServer(t, http.StatusOK)
			}
			orig := watchdogMainProcess
			t.Cleanup(func() { watchdogMainProcess = orig })
			watchdogMainProcess = func(string) (watchdogLook, error) { return watchdogLook{main: tc.main, pid: pid}, nil }
			bin := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, bin, "new")
			writeExecutable(t, bin+".old", "old")
			if err := RunUpgradeWatchdog(bin, passed, 300*time.Millisecond, 0, 20*time.Millisecond, true); err != nil {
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

// A daemon from before #4768 passes port 8080, whatever it serves, and another
// program may hold that. The new binary's watchdog finds the address itself.
func TestHandOverFindsTheRunningDaemon(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		foreign bool
		watched bool
	}{
		"another port":                        {daemonAnswer, false, true},
		"another port, other program on 8080": {daemonAnswer, true, true},
		"no /health, other program on 8080":   {"ok", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			pid, port := standInDaemon(t, tc.body)
			passed := closedHealthURL(t)
			if tc.foreign {
				passed = healthServer(t, http.StatusOK)
			}
			orig := replacedDaemonPID
			t.Cleanup(func() { replacedDaemonPID = orig })
			replacedDaemonPID = func(string) int { return pid }
			argsFile := fakeSystemdRun(t, "exit 0")
			ok, err := HandOverUpgradeWatchdog(filepath.Join(t.TempDir(), "containariumd"), passed)
			if ok != tc.watched || errors.Is(err, ErrUpgradeNotWatched) == tc.watched {
				t.Fatalf("handed over = %v, %v; want %v", ok, err, tc.watched)
			}
			args, _ := os.ReadFile(argsFile)
			if want := localHealthURL(port); tc.watched && !strings.Contains(string(args), want) {
				t.Errorf("unit does not watch %s:\n%s", want, args)
			}
		})
	}
}

// The watchdog's parent counts as the daemon only if it runs the replaced
// binary: started by hand, it is a shell.
func TestReplacedDaemonPID(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "containariumd")
	if got := replacedDaemonPID(bin); got != 0 {
		t.Errorf("no replaced binary: pid = %d, want 0", got)
	}
	if err := os.Symlink("/proc/"+strconv.Itoa(os.Getppid())+"/exe", bin+".old"); err != nil {
		t.Fatal(err)
	}
	if got := replacedDaemonPID(bin); got != os.Getppid() {
		t.Errorf("pid = %d, want the parent %d", got, os.Getppid())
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
	got, known := listeningPorts("/proc", os.Getpid())
	if !known {
		t.Fatal("own ports not readable")
	}
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("port %d missing in %v", p, got)
		}
	}
	// Only the process's own sockets, not all of its network namespace.
	if other, _ := listeningPorts("/proc", os.Getppid()); slices.Contains(other, want[0]) {
		t.Errorf("port %d of this process reported for its parent", want[0])
	}

	// Nothing read is not the same as no port.
	proc := t.TempDir()
	if _, known := listeningPorts(proc, 7); known {
		t.Error("no such process, but its ports are known")
	}
	if err := os.MkdirAll(filepath.Join(proc, "7", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, known := listeningPorts(proc, 7); known {
		t.Error("no socket table, but the ports are known")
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
