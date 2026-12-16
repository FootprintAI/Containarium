//go:build ebpf_load && linux

// The workspace watch under load (#4377): one box opening a watched file at
// 10,000 opens a second while the daemon's consumer drains the ring. Every
// open is accounted for: delivered to the consumer, or counted as lost.
// Nothing disappears without a count.
package netbpf

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	wsOpenerFileEnv = "NETBPF_WS_OPENER_FILE"
	wsOpenerRate    = 10000
	wsOpenerSeconds = 3
)

// TestWorkspaceOpenerHelper is the opener, run as a child inside the test
// cgroup by TestWorkspaceWatch_TenThousandOpensPerSecond. Run directly it
// does nothing (and passes: the lane fails on any skip).
func TestWorkspaceOpenerHelper(t *testing.T) {
	file := os.Getenv(wsOpenerFileEnv)
	if file == "" {
		return
	}
	// Paced in 1 ms steps: rate/1000 opens per step.
	perStep := wsOpenerRate / 1000
	n := 0
	start := time.Now()
	for step := 0; step < wsOpenerSeconds*1000; step++ {
		for i := 0; i < perStep; i++ {
			f, err := os.Open(file)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			_ = f.Close()
			n++
		}
		if d := time.Until(start.Add(time.Duration(step+1) * time.Millisecond)); d > 0 {
			time.Sleep(d)
		}
	}
	fmt.Printf("OPENS=%d ELAPSED=%s\n", n, time.Since(start))
}

func TestWorkspaceWatch_TenThousandOpensPerSecond(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	cg := newTestCgroup(t, "ws-rate")
	ws := workspaceFixture(t, "f.go")
	if err := w.WatchWorkspace(cg.id, 0, ws); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	var delivered atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ConsumeWorkspaceOpenEvents(ctx, rd, 0, func(WorkspaceOpenEvent) { delivered.Add(1) },
			func(err error) { t.Errorf("consumer: %v", err) })
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = rd.Close()
	})

	// The child is this test binary, started in the cgroup from "/", so only
	// its opens of f.go fall under the prefix.
	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkspaceOpenerHelper$", "-test.count=1") // #nosec G204 -- the test binary itself
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), wsOpenerFileEnv+"="+filepath.Join(ws, "f.go"))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cg.fd}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("opener: %v\n%s", err, out)
	}
	var opens uint64
	var elapsed string
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "OPENS="); ok {
			f := strings.Fields(rest)
			opens, _ = strconv.ParseUint(f[0], 10, 64)
			if len(f) > 1 {
				elapsed = strings.TrimPrefix(f[1], "ELAPSED=")
			}
		}
	}
	if opens != wsOpenerRate*wsOpenerSeconds {
		t.Fatalf("opener reported %d opens, want %d:\n%s", opens, wsOpenerRate*wsOpenerSeconds, out)
	}

	// Let the consumer drain what is left, then check the books.
	deadline := time.Now().Add(5 * time.Second)
	var emitted, lost, unresolved uint64
	for {
		if emitted, lost, unresolved, err = w.WorkspaceStats(); err != nil {
			t.Fatal(err)
		}
		if delivered.Load() >= emitted || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("%d opens in %s: %d delivered, %d emitted, %d lost, %d unresolved", opens, elapsed, delivered.Load(), emitted, lost, unresolved)
	if emitted+lost != opens {
		t.Errorf("emitted %d + lost %d = %d, want every one of the %d opens accounted for", emitted, lost, emitted+lost, opens)
	}
	if delivered.Load() != emitted {
		t.Errorf("consumer got %d records, the kernel emitted %d", delivered.Load(), emitted)
	}
	if unresolved != 0 {
		t.Errorf("unresolved = %d, want 0 for a short path", unresolved)
	}
}
