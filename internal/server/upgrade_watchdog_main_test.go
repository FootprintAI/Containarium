package server

import (
	"errors"
	"io"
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
	watchdogMainProcess = func(string) (watchdogLook, error) { return watchdogLook{main: mainInstalled}, nil }
	watchdogSettle = 0
}

var realWatchdogMainProcess = watchdogMainProcess

// watchdogRun runs the watchdog over a scripted upgrade. at returns, for the
// time since the start, what the service runs and whether /health answers.
func watchdogRun(t *testing.T, timeout, restartWait time.Duration, at func(time.Duration) (watchdogLook, bool)) (bin, logged string, took time.Duration) {
	t.Helper()
	return watchdogRunHealth(t, timeout, restartWait, func(d time.Duration) (watchdogLook, string) {
		l, ok := at(d)
		if !ok {
			return l, ""
		}
		return l, `{"status":"healthy"}`
	})
}

// watchdogRunHealth is watchdogRun with the text /health answers, "" for none.
func watchdogRunHealth(t *testing.T, timeout, restartWait time.Duration, at func(time.Duration) (watchdogLook, string)) (bin, logged string, took time.Duration) {
	t.Helper()
	origMain, origWait := watchdogMainProcess, watchdogRestartWait
	t.Cleanup(func() { watchdogMainProcess, watchdogRestartWait = origMain, origWait })
	watchdogRestartWait = restartWait

	start := time.Now()
	watchdogMainProcess = func(string) (watchdogLook, error) {
		l, _ := at(time.Since(start))
		if l.main == mainUnknown {
			return l, errors.New("no systemctl")
		}
		return l, nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, body := at(time.Since(start))
		if body == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = io.WriteString(w, body)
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
	previousFor := func(d time.Duration, then watchdogMain, healthyAt time.Duration) func(time.Duration) (watchdogLook, bool) {
		return func(at time.Duration) (watchdogLook, bool) {
			if at < d {
				return watchdogLook{main: mainPrevious, invocation: "previous"}, true
			}
			return watchdogLook{main: then, invocation: "new"}, at >= healthyAt
		}
	}
	const never = time.Hour
	for name, tc := range map[string]struct {
		at      func(time.Duration) (watchdogLook, bool)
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
	flip := func(at time.Duration) (watchdogLook, bool) {
		if at/(50*time.Millisecond)%2 == 0 {
			return watchdogLook{main: mainInstalled}, false
		}
		return watchdogLook{main: mainNone}, false
	}
	bin, _, took := watchdogRun(t, 400*time.Millisecond, time.Minute, flip)
	if bin != "old" || took > 5*time.Second {
		t.Errorf("binary %q after %s, want a rollback after the timeout", bin, took)
	}
}

// A crashing daemon that leaves a child process behind keeps the service
// stopping, like the previous daemon did before it. It is still the new one.
func TestWatchdogCrashLoopThatIsSlowToStop(t *testing.T) {
	const ms = time.Millisecond
	for name, gap := range map[string]time.Duration{"gap seen": 60 * ms, "gap never seen": 0} {
		t.Run(name, func(t *testing.T) {
			bin, logged, _ := watchdogRun(t, 400*ms, 1500*ms, func(at time.Duration) (watchdogLook, bool) {
				if at < 100*ms {
					return watchdogLook{main: mainPrevious, invocation: "previous"}, true
				}
				if at < 200*ms { // its main process has ended, a child has not
					return watchdogLook{main: mainNone, stopping: true, invocation: "previous"}, false
				}
				if at < 200*ms+gap {
					return watchdogLook{main: mainNone, invocation: "previous"}, false
				}
				start := (at - 200*ms) / (150 * ms)
				return watchdogLook{main: mainNone, stopping: true, invocation: "new-" + strconv.Itoa(int(start))}, false
			})
			if bin != "old" {
				t.Errorf("not rolled back: %s", logged)
			}
			if strings.Count(logged, "previous daemon is still running") != 1 {
				t.Errorf("the new daemon was taken for the previous one: %s", logged)
			}
		})
	}
}

func TestWatchdogView(t *testing.T) {
	previous := watchdogLook{main: mainPrevious, invocation: "a"}
	previousStopping := watchdogLook{main: mainPrevious, stopping: true, invocation: "a"}
	leftBehind := func(id string) watchdogLook { return watchdogLook{main: mainNone, stopping: true, invocation: id} }
	wrapper := func(id string, stopping bool) watchdogLook {
		return watchdogLook{main: mainUnknown, stopping: stopping, invocation: id}
	}
	for name, tc := range map[string]struct {
		looks []watchdogLook
		want  []watchdogMain
	}{
		"slow stop, then children":     {[]watchdogLook{previous, previousStopping, leftBehind("a")}, []watchdogMain{mainPrevious, mainPrevious, mainPrevious}},
		"new one crashed, gap seen":    {[]watchdogLook{previous, {main: mainNone, invocation: "a"}, leftBehind("")}, []watchdogMain{mainPrevious, mainNone, mainNone}},
		"new one crashed, no gap seen": {[]watchdogLook{previous, leftBehind("b"), leftBehind("c")}, []watchdogMain{mainPrevious, mainNone, mainNone}},
		"new one seen running":         {[]watchdogLook{previous, {main: mainInstalled, invocation: "b"}, leftBehind("b")}, []watchdogMain{mainPrevious, mainInstalled, mainNone}},
		"new one stopping":             {[]watchdogLook{previous, {main: mainInstalled, stopping: true, invocation: "b"}}, []watchdogMain{mainPrevious, mainInstalled}},
		"wrapper, slow stop":           {[]watchdogLook{wrapper("a", false), wrapper("a", true)}, []watchdogMain{mainUnknown, mainPrevious}},
		"wrapper, new one stopping":    {[]watchdogLook{wrapper("a", false), wrapper("b", true)}, []watchdogMain{mainUnknown, mainUnknown}},
		"no invocation IDs":            {[]watchdogLook{leftBehind(""), leftBehind("")}, []watchdogMain{mainPrevious, mainPrevious}},
	} {
		t.Run(name, func(t *testing.T) {
			var v watchdogView
			for i, l := range tc.looks {
				if got := v.see(l); got != tc.want[i] {
					t.Errorf("look %d: got %v, want %v", i, got, tc.want[i])
				}
			}
		})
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
				func(time.Duration) (watchdogLook, bool) { return watchdogLook{}, tc.healthy })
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
		return "LoadState=" + load + "\nActiveState=" + active + "\nMainPID=" + pid + "\nInvocationID=id-" + pid + "\nNRestarts=3"
	}
	absent := show("not-found", "inactive", "0")
	for name, tc := range map[string]struct {
		main, other string // `systemctl show` of the two unit names
		want        watchdogMain
	}{
		"installed":             {show("loaded", "active", newPID), absent, mainInstalled},
		"previous":              {show("loaded", "active", oldPID), absent, mainPrevious},
		"previous stopping":     {show("loaded", "deactivating", oldPID), absent, mainPrevious},
		"only children left":    {show("loaded", "deactivating", "0"), absent, mainNone},
		"crash loop":            {show("loaded", "activating", "0"), absent, mainNone},
		"failed":                {show("loaded", "failed", "0"), absent, mainNone},
		"something else":        {show("loaded", "active", strconv.Itoa(os.Getpid())), absent, mainUnknown},
		"process gone":          {show("loaded", "active", "999999999"), absent, mainUnknown},
		"no unit":               {absent, absent, mainUnknown},
		"other name":            {absent, show("loaded", "active", oldPID), mainPrevious},
		"other name, installed": {absent, show("loaded", "active", newPID), mainInstalled},
		"other name, children":  {show("loaded", "inactive", "0"), show("loaded", "deactivating", "0"), mainNone},
		"other name running":    {show("loaded", "inactive", "0"), show("loaded", "active", newPID), mainInstalled},
	} {
		t.Run(name, func(t *testing.T) {
			path := t.TempDir()
			writeExecutable(t, filepath.Join(path, "systemctl"),
				"#!/bin/sh\nfor u; do :; done\nif [ \"$u\" = containarium.service ]; then echo '"+tc.main+"'; else echo '"+tc.other+"'; fi\n")
			t.Setenv("PATH", path)
			got, err := realWatchdogMainProcess(bin)
			if got.main != tc.want || (err != nil) != (tc.want == mainUnknown) {
				t.Errorf("got %v (%v), want %v", got.main, err, tc.want)
			}
			if strings.Contains(tc.main+tc.other, "deactivating") != got.stopping {
				t.Errorf("stopping = %v", got.stopping)
			}
			if name == "previous" && (got.invocation != "id-"+oldPID || got.restarts != 3) {
				t.Errorf("invocation = %q, restarts = %d", got.invocation, got.restarts)
			}
		})
	}
	t.Run("no systemctl", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if got, err := realWatchdogMainProcess(bin); got.main != mainUnknown || err == nil {
			t.Errorf("got %v (%v), want unknown with a reason", got.main, err)
		}
	})
}
