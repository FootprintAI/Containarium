package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeSystemdRun puts a systemd-run on an otherwise empty PATH that records
// its arguments, one per line, and exits with the given status. An empty body
// leaves systemd-run absent. No test here may reach the machine's own systemd.
func fakeSystemdRun(t *testing.T, body string) (argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	if body != "" {
		script := "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done > '" + argsFile + "'\n" + body + "\n"
		writeExecutable(t, filepath.Join(dir, "systemd-run"), script)
	}
	t.Setenv("PATH", dir)
	return argsFile
}

func healthServer(t *testing.T, code int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	t.Cleanup(srv.Close)
	return srv.URL + "/health"
}

// #4756: the watchdog re-runs itself as a transient unit, with its flags, its
// log file and a marker that stops it from doing so again.
func TestHandOverUpgradeWatchdog_StartsTransientUnit(t *testing.T) {
	argsFile := fakeSystemdRun(t, "exit 0")
	bin := filepath.Join(t.TempDir(), "containariumd")
	url := healthServer(t, http.StatusOK)

	if ok, err := HandOverUpgradeWatchdog(bin, url); !ok || err != nil {
		t.Fatalf("not handed over although systemd-run succeeded: %v", err)
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(raw)), "\n")
	command := strings.Join(args[len(args)-7:], " ")
	want := bin + " upgrade-watchdog --" + WatchdogInOwnUnitFlag + " --binary-path " + bin + " --health-url " + url
	if command != want {
		t.Errorf("command = %q, want %q", command, want)
	}
	all := strings.Join(args, "\n")
	for _, want := range []string{"--no-ask-password", "--collect", "--property=StandardOutput=append:" + WatchdogLogPath(bin)} {
		if !strings.Contains(all, want) {
			t.Errorf("systemd-run arguments lack %q:\n%s", want, all)
		}
	}
	fi, err := os.Stat(WatchdogLogPath(bin))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("log must exist with mode 0600 before systemd opens it: %v %v", fi, err)
	}
}

// Two upgrades shortly after each other must not collide on a unit name.
func TestHandOverUpgradeWatchdog_UnitNamesDiffer(t *testing.T) {
	argsFile := fakeSystemdRun(t, "exit 0")
	bin := filepath.Join(t.TempDir(), "containariumd")
	url := healthServer(t, http.StatusOK)
	seen := map[string]bool{}
	for range 3 {
		if ok, err := HandOverUpgradeWatchdog(bin, url); !ok || err != nil {
			t.Fatalf("not handed over: %v", err)
		}
		raw, _ := os.ReadFile(argsFile)
		name := regexp.MustCompile(`(?m)^--unit=containarium-upgrade-watchdog-.+$`).FindString(string(raw))
		if name == "" || seen[name] {
			t.Fatalf("unit name %q missing or reused", name)
		}
		seen[name] = true
	}
}

// Without a usable systemd-run the watchdog carries on in place and says why.
func TestHandOverUpgradeWatchdog_FallsBack(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"absent":  {"", "executable file not found"},
		"refuses": {"echo 'System has not been booted with systemd' >&2; exit 1", "not been booted with systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeSystemdRun(t, tc.body)
			out := captureLogs(t)
			ok, err := HandOverUpgradeWatchdog(filepath.Join(t.TempDir(), "containariumd"), healthServer(t, http.StatusOK))
			if ok || err != nil {
				t.Fatalf("must watch in place: handed over %v, %v", ok, err)
			}
			if s := out.String(); !strings.Contains(s, tc.want) || !strings.Contains(s, "no automatic rollback") {
				t.Errorf("log does not give the reason and the consequence: %q", s)
			}
		})
	}
}

// The daemon being replaced still runs when the watchdog starts. If its
// /health does not answer at this URL (another --http-port, --rest=false), the
// URL proves nothing about the new daemon, and a rollback would undo a good
// upgrade. A probe that only times out proves nothing either way.
func TestHandOverUpgradeWatchdog_Baseline(t *testing.T) {
	gone := httptest.NewServer(nil)
	gone.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)

	for name, tc := range map[string]struct {
		url       string
		unitWants bool
	}{
		"refused":  {gone.URL + "/health", false},
		"not ours": {healthServer(t, http.StatusNotFound), false},
		"healthy":  {healthServer(t, http.StatusOK), true},
		"slow":     {slow.URL + "/health", true},
	} {
		t.Run(name, func(t *testing.T) {
			argsFile := fakeSystemdRun(t, "exit 0")
			out := captureLogs(t)
			// Not watched is an error, so that the daemon's journal does not
			// report the upgrade as protected.
			ok, err := HandOverUpgradeWatchdog(filepath.Join(t.TempDir(), "containariumd"), tc.url)
			if ok != tc.unitWants || errors.Is(err, ErrUpgradeNotWatched) == tc.unitWants {
				t.Fatalf("handed over = %v, %v; want %v", ok, err, tc.unitWants)
			}
			_, err = os.Stat(argsFile)
			if started := err == nil; started != tc.unitWants {
				t.Errorf("unit started = %v, want %v", started, tc.unitWants)
			}
			if !tc.unitWants && !strings.Contains(out.String(), "cannot judge this upgrade") {
				t.Errorf("log does not say the upgrade is not watched: %q", out)
			}
		})
	}
}

// A watchdog that outlives the restart can meet the next upgrade. It must not
// roll that one back, nor move its .old away.
func TestWatchdogStandsDownWhenBinaryReplaced(t *testing.T) {
	for name, code := range map[string]int{"healthy": http.StatusOK, "unhealthy": http.StatusServiceUnavailable} {
		t.Run(name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, bin, "first upgrade")
			writeExecutable(t, bin+".old", "original")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
			defer srv.Close()

			// The next upgrade swaps during this watchdog's initial delay.
			go func() {
				time.Sleep(100 * time.Millisecond)
				_ = os.WriteFile(bin+".new", []byte("second upgrade"), 0o755)
				_ = os.Rename(bin, bin+".old")
				_ = os.Rename(bin+".new", bin)
			}()
			if err := RunUpgradeWatchdog(bin, srv.URL, 600*time.Millisecond, 400*time.Millisecond, 100*time.Millisecond, true); err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]string{bin: "second upgrade", bin + ".old": "first upgrade"} {
				if got, _ := os.ReadFile(path); string(got) != want {
					t.Errorf("%s = %q, want %q", filepath.Base(path), got, want)
				}
			}
		})
	}
}

// Between the two renames of an upgrade there is no file at the path.
func TestBinaryReplaced_Missing(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, bin, "x")
	before, _ := os.Stat(bin)
	if binaryReplaced(before, bin) {
		t.Error("unchanged file reported as replaced")
	}
	if err := os.Rename(bin, bin+".old"); err != nil {
		t.Fatal(err)
	}
	if !binaryReplaced(before, bin) {
		t.Error("missing file reported as unchanged")
	}
}

// A host whose daemon unit is named containarium-daemon is restarted on
// rollback too, as the upgrade does.
func TestWatchdogRestartDaemon_FallsBackToOtherUnitName(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	writeExecutable(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\necho \"$*\" >> '"+calls+"'\n[ \"$2\" = containarium-daemon ]\n")
	t.Setenv("PATH", dir)
	if out, err := watchdogRestartDaemon(); err != nil {
		t.Fatalf("restart failed: %v %s", err, out)
	}
	got, _ := os.ReadFile(calls)
	if want := "restart containarium\nrestart containarium-daemon\n"; string(got) != want {
		t.Errorf("systemctl calls = %q, want %q", got, want)
	}
}

// The restart follows launchWatchdog, so it returns only once the watchdog has
// left this service's control group, or after a bounded wait.
func TestLaunchWatchdogWaitsForHandOver(t *testing.T) {
	orig := watchdogHandOverWait
	t.Cleanup(func() { watchdogHandOverWait = orig })
	for name, tc := range map[string]struct {
		script  string
		wait    time.Duration
		wantLog string
	}{
		"handed over": {"#!/bin/sh\nsleep 0.3\necho done\n", 10 * time.Second, "upgrade watchdog launched"},
		"stays":       {"#!/bin/sh\nexec sleep 5\n", 200 * time.Millisecond, "still in this service's control group"},
		"fails":       {"#!/bin/sh\nexit 3\n", 10 * time.Second, "WARNING: upgrade watchdog exited"},
	} {
		t.Run(name, func(t *testing.T) {
			watchdogHandOverWait = tc.wait
			bin := filepath.Join(t.TempDir(), "containariumd")
			writeExecutable(t, bin, tc.script)
			out := captureLogs(t)
			(&AutoUpdater{binaryPath: bin, watchdogHealthURL: "http://localhost:8080/health"}).launchWatchdog()
			if !strings.Contains(out.String(), tc.wantLog) {
				t.Errorf("log = %q, want %q", out, tc.wantLog)
			}
			if name == "handed over" {
				if got, _ := os.ReadFile(WatchdogLogPath(bin)); string(got) != "done\n" {
					t.Errorf("returned before the watchdog was done: log %q", got)
				}
			}
		})
	}
}
