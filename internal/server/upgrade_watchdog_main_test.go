package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests have no service. Unless one says otherwise, the service runs the
// installed binary, and no test asks the machine's own systemd.
func init() {
	watchdogMainProcess = func(string) (watchdogMain, error) { return mainInstalled, nil }
}

var realWatchdogMainProcess = watchdogMainProcess

// watchdogRun runs the watchdog over a scripted upgrade. at returns, for the
// time since the start, what the service runs and whether /health answers.
func watchdogRun(t *testing.T, timeout, restartWait time.Duration, at func(time.Duration) (watchdogMain, bool)) (bin, logged string, took time.Duration) {
	t.Helper()
	origMain, origWait := watchdogMainProcess, watchdogRestartWait
	t.Cleanup(func() { watchdogMainProcess, watchdogRestartWait = origMain, origWait })
	watchdogRestartWait = restartWait

	start := time.Now()
	watchdogMainProcess = func(string) (watchdogMain, error) {
		m, _ := at(time.Since(start))
		if m == mainUnknown {
			return m, errors.New("no systemctl")
		}
		return m, nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := at(time.Since(start)); !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)

	path := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, path, "new")
	writeExecutable(t, path+".old", "old")
	out := captureLogs(t)
	if err := RunUpgradeWatchdog(path, srv.URL, timeout, 0, 20*time.Millisecond, true); err != nil {
		t.Fatal(err)
	}
	took = time.Since(start)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(got), out.String(), took
}

// The daemon being replaced answers /health until it has stopped. That says
// nothing about the new one, and uses up none of its time.
func TestWatchdogWaitsForPreviousDaemon(t *testing.T) {
	const ms = time.Millisecond
	previousFor := func(d time.Duration, then watchdogMain, healthyAt time.Duration) func(time.Duration) (watchdogMain, bool) {
		return func(at time.Duration) (watchdogMain, bool) {
			if at < d {
				return mainPrevious, true
			}
			return then, at >= healthyAt
		}
	}
	const never = time.Hour
	for name, tc := range map[string]struct {
		at      func(time.Duration) (watchdogMain, bool)
		want    string
		wantLog string
	}{
		"bad release after a slow stop":  {previousFor(600*ms, mainInstalled, never), "old", "rolling back"},
		"good release after a slow stop": {previousFor(600*ms, mainInstalled, 800*ms), "new", "upgrade succeeded"},
		"crash loop":                     {previousFor(100*ms, mainNone, never), "old", "rolling back"},
		"never stops":                    {previousFor(never, mainPrevious, never), "new", "was not tried"},
	} {
		t.Run(name, func(t *testing.T) {
			bin, logged, took := watchdogRun(t, 400*ms, 1500*ms, tc.at)
			if bin != tc.want {
				t.Errorf("installed binary = %q, want %q", bin, tc.want)
			}
			if !strings.Contains(logged, tc.wantLog) {
				t.Errorf("log lacks %q: %s", tc.wantLog, logged)
			}
			if took > 5*time.Second {
				t.Errorf("took %s", took)
			}
		})
	}
}

// The clock runs across the restarts of a daemon that crashes on start.
func TestWatchdogCrashLoopDoesNotRestartClock(t *testing.T) {
	flip := func(at time.Duration) (watchdogMain, bool) {
		if at/(50*time.Millisecond)%2 == 0 {
			return mainInstalled, false
		}
		return mainNone, false
	}
	bin, _, took := watchdogRun(t, 400*time.Millisecond, time.Minute, flip)
	if bin != "old" || took > 5*time.Second {
		t.Errorf("binary %q after %s, want a rollback after the timeout", bin, took)
	}
}

// Without knowing which daemon answers, an answer is no proof of success, and
// no healthy release may be rolled back.
func TestWatchdogUnknownMainProcess(t *testing.T) {
	for name, tc := range map[string]struct {
		healthy       bool
		want, wantLog string
	}{
		"answers":       {true, "new", "not certainly from the new daemon"},
		"never answers": {false, "old", "rolling back"},
	} {
		t.Run(name, func(t *testing.T) {
			bin, logged, _ := watchdogRun(t, 300*time.Millisecond, 700*time.Millisecond,
				func(time.Duration) (watchdogMain, bool) { return mainUnknown, tc.healthy })
			if bin != tc.want {
				t.Errorf("installed binary = %q, want %q", bin, tc.want)
			}
			if !strings.Contains(logged, tc.wantLog) || strings.Count(logged, "no systemctl") != 1 {
				t.Errorf("log lacks %q or does not give the reason once: %s", tc.wantLog, logged)
			}
		})
	}
}

func TestWatchdogMainProcess(t *testing.T) {
	// A shell, because it is a program of its own on every distribution, while
	// sleep can be a multi-call binary that does not work from a copy.
	shell, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	// A real process whose executable is moved to .old, as an upgrade does.
	dir := t.TempDir()
	bin := filepath.Join(dir, "containariumd")
	content, err := os.ReadFile(shell)
	if err != nil {
		t.Fatal(err)
	}
	start := func() string {
		writeExecutable(t, bin, string(content))
		cmd := exec.Command(bin, "-c", "read line") // until stdin closes
		cmd.Args[0] = "sh"
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
		return strconv.Itoa(cmd.Process.Pid)
	}
	oldPID := start()
	if err := os.Rename(bin, bin+".old"); err != nil {
		t.Fatal(err)
	}
	newPID := start()

	show := func(load, active, pid string) string {
		return "LoadState=" + load + "\nActiveState=" + active + "\nMainPID=" + pid
	}
	absent := show("not-found", "inactive", "0")
	for name, tc := range map[string]struct {
		main, other string // `systemctl show` of the two unit names
		want        watchdogMain
	}{
		"installed":             {show("loaded", "active", newPID), absent, mainInstalled},
		"previous":              {show("loaded", "active", oldPID), absent, mainPrevious},
		"previous stopping":     {show("loaded", "deactivating", oldPID), absent, mainPrevious},
		"only children left":    {show("loaded", "deactivating", "0"), absent, mainPrevious},
		"crash loop":            {show("loaded", "activating", "0"), absent, mainNone},
		"failed":                {show("loaded", "failed", "0"), absent, mainNone},
		"something else":        {show("loaded", "active", strconv.Itoa(os.Getpid())), absent, mainUnknown},
		"process gone":          {show("loaded", "active", "999999999"), absent, mainUnknown},
		"no unit":               {absent, absent, mainUnknown},
		"other name":            {absent, show("loaded", "active", oldPID), mainPrevious},
		"other name, installed": {absent, show("loaded", "active", newPID), mainInstalled},
		"other name running":    {show("loaded", "inactive", "0"), show("loaded", "active", newPID), mainInstalled},
	} {
		t.Run(name, func(t *testing.T) {
			path := t.TempDir()
			writeExecutable(t, filepath.Join(path, "systemctl"),
				"#!/bin/sh\nfor u; do :; done\nif [ \"$u\" = containarium.service ]; then echo '"+tc.main+"'; else echo '"+tc.other+"'; fi\n")
			t.Setenv("PATH", path)
			got, err := realWatchdogMainProcess(bin)
			if got != tc.want || (err != nil) != (tc.want == mainUnknown) {
				t.Errorf("got %v (%v), want %v", got, err, tc.want)
			}
		})
	}
	t.Run("no systemctl", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if got, err := realWatchdogMainProcess(bin); got != mainUnknown || err == nil {
			t.Errorf("got %v (%v), want unknown with a reason", got, err)
		}
	})
}
