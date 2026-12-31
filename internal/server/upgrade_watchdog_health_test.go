package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/pkg/version"
)

// A daemon answers /health with 200 long before its startup is over, and also
// runs on for good as "degraded". Only the first can still fail (#4796).
func TestWatchdogWaitsForStartup(t *testing.T) {
	const (
		ms       = time.Millisecond
		starting = `{"status":"degraded","reason":"waiting for postgres","starting":true}`
		degraded = `{"status":"degraded","reason":"postgres unavailable"}`
		healthy  = `{"status":"healthy"}`
	)
	first := watchdogLook{main: mainInstalled, invocation: "1"}
	down := watchdogLook{main: mainNone, invocation: "1"}
	// restarted by systemd every 150 ms, up for the first 100 ms of that
	loop := func(d time.Duration, body string) (watchdogLook, string) {
		if d%(150*ms) >= 100*ms {
			return down, ""
		}
		n := int(d/(150*ms)) + 1
		return watchdogLook{main: mainInstalled, invocation: "restart-" + strconv.Itoa(n), restarts: n}, body
	}
	for name, tc := range map[string]struct {
		at      func(time.Duration) (watchdogLook, string)
		want    string
		wantLog string
	}{
		"slow start, then healthy": {func(d time.Duration) (watchdogLook, string) {
			if d < 900*ms {
				return first, starting
			}
			return first, healthy
		}, "new", `still starting: "waiting for postgres"`},
		"slow start, then degraded for good": {func(d time.Duration) (watchdogLook, string) {
			if d < 900*ms {
				return first, starting
			}
			return first, degraded
		}, "new", `has started (degraded: "postgres unavailable")`},
		"startup fails late, then again and again": {func(d time.Duration) (watchdogLook, string) {
			if d < 900*ms {
				return first, starting
			}
			return loop(d-900*ms, starting)
		}, "old", "rolling back"},
		"first start fails, second is slow and good": {func(d time.Duration) (watchdogLook, string) {
			switch {
			case d < 200*ms:
				return first, starting
			case d < 250*ms:
				return down, ""
			case d < 1100*ms:
				return watchdogLook{main: mainInstalled, invocation: "2", restarts: 1}, starting
			}
			return watchdogLook{main: mainInstalled, invocation: "2", restarts: 1}, healthy
		}, "new", "upgrade succeeded"},
		"every start fails slowly": {func(d time.Duration) (watchdogLook, string) {
			if d%(600*ms) >= 550*ms {
				return down, ""
			}
			n := int(d / (600 * ms))
			return watchdogLook{main: mainInstalled, invocation: strconv.Itoa(n), restarts: n}, starting
		}, "old", "rolling back"},
		"never finishes starting": {func(time.Duration) (watchdogLook, string) {
			return first, starting
		}, "old", "rolling back"},
		"exits right after its startup, every time": {func(d time.Duration) (watchdogLook, string) {
			return loop(d, healthy)
		}, "old", "did not run on"},
		"restarted by hand while starting": {func(d time.Duration) (watchdogLook, string) {
			switch {
			case d < 200*ms:
				return first, starting
			case d < 900*ms:
				return watchdogLook{main: mainInstalled, invocation: "2"}, starting
			}
			return watchdogLook{main: mainInstalled, invocation: "2"}, healthy
		}, "new", "upgrade succeeded"},
		"starts just in time": {func(d time.Duration) (watchdogLook, string) {
			if d < 350*ms {
				return first, ""
			}
			return first, healthy
		}, "new", "upgrade succeeded"},
		"answer without the field, not JSON": {func(time.Duration) (watchdogLook, string) {
			return first, "ok"
		}, "new", "upgrade succeeded"},
	} {
		t.Run(name, func(t *testing.T) {
			origStart, origSettle := watchdogStartWait, watchdogSettle
			t.Cleanup(func() { watchdogStartWait, watchdogSettle = origStart, origSettle })
			watchdogStartWait, watchdogSettle = 1500*ms, 200*ms
			bin, logged, took := watchdogRunHealth(t, 400*ms, time.Minute, tc.at)
			if bin != tc.want || !strings.Contains(logged, tc.wantLog) {
				t.Errorf("binary %q, want %q and %q in the log:\n%s", bin, tc.want, tc.wantLog, logged)
			}
			if took > 5*time.Second {
				t.Errorf("took %s", took)
			}
			if n := strings.Count(logged, "still starting:"); n > 1 {
				t.Errorf("the same reason logged %d times", n)
			}
		})
	}
}

// One look that fails, late in a slow start, says nothing about the daemon.
func TestWatchdogUnknownLookLateInTheStart(t *testing.T) {
	const ms = time.Millisecond
	const starting = `{"status":"degraded","starting":true}`
	bin, logged, took := watchdogRunHealth(t, 400*ms, 300*ms, func(d time.Duration) (watchdogLook, string) {
		switch {
		case d >= 500*ms && d < 600*ms:
			return watchdogLook{}, starting
		case d < 800*ms:
			return watchdogLook{main: mainInstalled, invocation: "1"}, starting
		}
		return watchdogLook{main: mainNone, invocation: "1"}, "" // the startup failed
	})
	if bin != "old" || took > 5*time.Second {
		t.Errorf("not rolled back after %s:\n%s", took, logged)
	}
}

// The watch ends also if looks keep failing now and then.
func TestWatchdogEndsWithUnsteadyLooks(t *testing.T) {
	const ms = time.Millisecond
	orig := watchdogStartWait
	t.Cleanup(func() { watchdogStartWait = orig })
	watchdogStartWait = 300 * ms
	_, logged, took := watchdogRunHealth(t, 200*ms, 300*ms, func(d time.Duration) (watchdogLook, string) {
		l := watchdogLook{main: mainInstalled, invocation: "1", restarts: 5}
		if d%(150*ms) < 75*ms {
			l = watchdogLook{}
		}
		return l, `{"status":"degraded","starting":true}`
	})
	if took > 5*time.Second {
		t.Errorf("took %s:\n%s", took, logged)
	}
}

// Nothing is settled while the daemon starts: .old and the record stay.
func TestWatchdogKeepsOldAndRecordUntilStarted(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, bin, goodBinary)
	writeExecutable(t, bin+".old", otherBinary)
	recordInstall(bin, binarySum(t, goodBinary), binarySum(t, otherBinary))

	started := make(chan struct{})
	polled := make(chan struct{}, 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-started:
			_, _ = w.Write([]byte(`{"status":"degraded"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"degraded","starting":true}`))
		}
		select {
		case polled <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- RunUpgradeWatchdog(bin, srv.URL, time.Minute, 0, 10*time.Millisecond, true) }()
	for range 3 {
		select {
		case <-polled:
		case err := <-done:
			t.Fatalf("the watch ended while the daemon was starting: %v", err)
		}
	}
	for _, f := range []string{bin + ".old", UpgradeRecordPath(bin)} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("while starting: %v", err)
		}
	}
	close(started)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin + ".prev"); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(UpgradeRecordPath(bin)); !os.IsNotExist(err) {
		t.Errorf("record after success: %v", err)
	}
}

// Both ends of the signal: what the daemon's startup listener sends is what
// the watchdog reads.
func TestWatchdogReadsTheStartupListener(t *testing.T) {
	sl, err := gateway.ListenStartup("127.0.0.1:0", "waiting for postgres")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sl.Close() })
	url := "http://" + sl.Addr().String() + "/health"
	client := &http.Client{Timeout: 3 * time.Second}
	want := watchdogHealth{ok: true, starting: true, reason: "waiting for postgres", version: version.GetVersion()}
	if got := getWatchdogHealth(client, url); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
