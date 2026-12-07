//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeWafHeartbeat struct {
	mu     sync.Mutex
	beats  []uint64
	closed bool
}

func (f *fakeWafHeartbeat) Beat(v uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beats = append(f.beats, v)
	return nil
}

func (f *fakeWafHeartbeat) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeWafHeartbeat) snapshot() ([]uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.beats...), f.closed
}

func TestWafServeIsASubcommand(t *testing.T) {
	cmd, _, err := newWafCmd().Find([]string{"serve"})
	if err != nil || cmd.Name() != "serve" {
		t.Fatalf("waf serve: %v %v", cmd, err)
	}
	for _, flag := range []string{"listen", "steer-set", "heartbeat-pin", "heartbeat-interval"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("no --%s flag", flag)
		}
	}
}

// The datapath calls a heartbeat older than a few seconds dead, so a slower
// beat would read as a process that is always down.
func TestWafServeRejectsASlowHeartbeat(t *testing.T) {
	for _, interval := range []string{"0s", "-1s", "3s", "1m"} {
		cmd := newWafCmd()
		cmd.SetArgs([]string{"serve", "--heartbeat-interval", interval})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--heartbeat-interval") {
			t.Errorf("--heartbeat-interval %s: %v, want a refusal", interval, err)
		}
	}
}

// The process beats only once it has been told what to inspect, and says
// "stopped" on the way out.
func TestRunWafServe_HeartbeatFollowsTheSteerSet(t *testing.T) {
	steer := filepath.Join(t.TempDir(), "steer-set.json")
	hb := &fakeWafHeartbeat{}
	listening := make(chan string, 1)
	deps := wafServeDeps{
		listen: func(addr string) (net.Listener, error) {
			ln, err := net.Listen("tcp", addr)
			if err == nil {
				listening <- ln.Addr().String()
			}
			return ln, err
		},
		openHeartbeat: func(string) (wafHeartbeat, error) { return hb, nil },
		events:        io.Discard,
	}
	opts := wafServeOptions{
		listen: "127.0.0.1:0", steerSet: steer, heartbeatPin: "/unused",
		heartbeatInterval: 10 * time.Millisecond, reloadInterval: 10 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runWafServe(ctx, opts, deps) }()
	select {
	case <-listening:
	case err := <-done:
		t.Fatalf("exited early: %v", err)
	}

	time.Sleep(100 * time.Millisecond)
	if beats, _ := hb.snapshot(); len(beats) != 0 {
		t.Fatalf("beating without a steer set: %v", beats)
	}
	if err := os.WriteFile(steer, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if beats, _ := hb.snapshot(); len(beats) > 1 && beats[0] != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat after the steer set appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runWafServe: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	beats, closed := hb.snapshot()
	if beats[len(beats)-1] != 0 || !closed {
		t.Fatalf("last beat %d, closed %v; want 0 and closed", beats[len(beats)-1], closed)
	}
}

func TestRunWafServe_FailsWithoutItsHeartbeat(t *testing.T) {
	err := runWafServe(context.Background(), wafServeOptions{
		listen: "127.0.0.1:0", steerSet: "unused", heartbeatPin: "/nope",
		heartbeatInterval: time.Second, reloadInterval: time.Second,
	}, wafServeDeps{
		listen:        func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) },
		openHeartbeat: func(string) (wafHeartbeat, error) { return nil, os.ErrPermission },
		events:        io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "heartbeat") {
		t.Fatalf("err = %v", err)
	}
}
