//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// #3130: the daemon bound its HTTP port only after waiting up to two minutes
// for the core containers and two more for Postgres, so for ~4 minutes the
// backend looked dead. It now binds first and reports "degraded" with the
// reason while it waits.

type startupHealthBody struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

func fetchStartupHealth(t *testing.T, addr string) startupHealthBody {
	t.Helper()
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/health status code = %d, want 200 (degraded is live, not down)", resp.StatusCode)
	}
	var b startupHealthBody
	if err := json.NewDecoder(resp.Body).Decode(&b); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	return b
}

func waitForReason(t *testing.T, addr, want string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got := fetchStartupHealth(t, addr)
		if got.Status == "degraded" && got.Reason == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("/health = %+v, want degraded with reason %q within %s", got, want, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// unreachablePostgresDSN points at a closed local port, so every ping fails
// fast with "connection refused".
func unreachablePostgresDSN(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return "postgres://u:p@127.0.0.1:" + strconv.Itoa(port) + "/db?connect_timeout=1&sslmode=disable"
}

// Acceptance test: with an unreachable Postgres and no core containers, the
// health endpoint answers within a few seconds with the degraded state.
func TestStartupHealth_DegradedWhileCoreContainersAndPostgresWaitsRun(t *testing.T) {
	sp := bindStartupHealth(true, "127.0.0.1", 0)
	if sp.listener == nil {
		t.Fatal("bindStartupHealth did not bind the HTTP port")
	}
	t.Cleanup(sp.Close)
	addr := sp.listener.Addr().String()

	// "No core containers": the core-container wait blocks until released.
	releaseCore := make(chan struct{})
	coreDone := make(chan struct{})
	go func() {
		sp.SetReason(startupReasonCoreContainers)
		<-releaseCore
		close(coreDone)
	}()

	start := time.Now()
	waitForReason(t, addr, startupReasonCoreContainers, 3*time.Second)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("/health took %s to answer, want a few seconds", d)
	}

	close(releaseCore)
	<-coreDone

	// Postgres wait against an unreachable DSN.
	pgDone := make(chan bool, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		pgDone <- waitForPostgres(ctx, unreachablePostgresDSN(t), 100*time.Millisecond, sp.SetReason)
	}()
	waitForReason(t, addr, startupReasonPostgres, 3*time.Second)

	select {
	case reachable := <-pgDone:
		if reachable {
			t.Fatal("waitForPostgres reported an unreachable DSN as reachable")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitForPostgres did not respect its deadline")
	}
	sp.SetReason(startupReasonInitialising)
	waitForReason(t, addr, startupReasonInitialising, time.Second)
}

func TestWaitForPostgres_ReachableDoesNotReportUnavailable(t *testing.T) {
	var reasons []string
	var pings atomic.Int32
	ping := func(context.Context, string) error { pings.Add(1); return nil }
	ok := waitForPostgresWith(context.Background(), "dsn", time.Millisecond, func(r string) { reasons = append(reasons, r) }, ping)
	if !ok {
		t.Fatal("reachable Postgres reported unreachable")
	}
	if pings.Load() != 1 {
		t.Errorf("pings = %d, want 1", pings.Load())
	}
	// The core-container reason must not linger while Postgres is checked,
	// and "unavailable" is only reported after a ping actually failed.
	if len(reasons) != 1 || reasons[0] != startupReasonWaitPostgres {
		t.Errorf("reasons = %q, want only %q", reasons, startupReasonWaitPostgres)
	}
}

func TestBindStartupHealth(t *testing.T) {
	if sp := bindStartupHealth(false, "127.0.0.1", 0); sp.listener != nil {
		sp.Close()
		t.Error("bound the HTTP port although REST is disabled")
	}

	// Port taken: startup carries on without the early listener; the
	// gateway reports the bind error later, exactly as before #3130.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	sp := bindStartupHealth(true, "127.0.0.1", taken.Addr().(*net.TCPAddr).Port)
	if sp.listener != nil {
		sp.Close()
		t.Error("listener non-nil although the port was taken")
	}
	sp.SetReason("x") // nil-safe
	sp.Close()        // nil-safe
}

// The persisted daemon config can change the HTTP port. Setting up the server
// after that can take minutes, so the final port must say "starting" at once:
// the upgrade watchdog rolls back a daemon that answers nowhere for 90 s
// (#4768).
func TestStartupHealth_MoveTo(t *testing.T) {
	const host = "127.0.0.1"
	port := func(sp startupHealth) int { return sp.listener.Addr().(*net.TCPAddr).Port }
	accepts := func(port int) bool {
		c, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	free := func() int {
		sp := bindStartupHealth(true, host, 0)
		defer sp.Close()
		return port(sp)
	}

	first := bindStartupHealth(true, host, 0)
	if got := first.moveTo(true, host, port(first)); got.listener != first.listener {
		t.Fatal("the port did not change, but the listener did")
	}

	saved := free()
	moved := first.moveTo(true, host, saved)
	if moved.listener == nil {
		t.Fatal("nothing listens on the saved port during the rest of the startup")
	}
	t.Cleanup(moved.Close)
	waitForReason(t, moved.listener.Addr().String(), startupReasonInitialising, 3*time.Second)
	if got := port(moved); got != saved {
		t.Errorf("listens on %d, want %d", got, saved)
	}
	if accepts(port(first)) {
		t.Error("the first port still accepts connections")
	}

	// The first port was taken by another program.
	fromNone := startupHealth{}.moveTo(true, host, free())
	if fromNone.listener == nil {
		t.Error("nothing listens on the saved port after the first one was taken")
	}
	fromNone.Close()

	last := port(moved)
	if got := moved.moveTo(false, host, last); got.listener != nil || accepts(last) {
		t.Error("still listening although REST was turned off")
	}
}

// runDaemon cannot run in a unit test, so check in its source that it moves
// after the saved config is read and before the server is set up.
func TestRunDaemonMovesStartupHealthToSavedPort(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	at := 0
	for _, step := range []string{
		"= loadSavedDaemonConfig(",
		`early = early.moveTo(enableREST, "", daemonHTTPPort)`,
		"early.listener,",
		"server.NewDualServer(",
	} {
		i := strings.Index(string(src[at:]), step)
		if i < 0 {
			t.Fatalf("daemon.go: %q missing, or not in this order", step)
		}
		at += i
	}
}
