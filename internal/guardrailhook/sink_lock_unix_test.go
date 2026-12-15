//go:build !windows

package guardrailhook

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// holdFlushLock holds the flush lock in dir, as a running flusher does, until
// the test ends.
func holdFlushLock(t *testing.T, dir string) {
	t.Helper()
	lf, err := os.OpenFile(filepath.Join(dir, flushLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lf.Close() })
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

func TestFlush_OnlyOneFlushRunsAtATime(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	holdFlushLock(t, f.dir)
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || !res.Busy || f.posts.Load() != 0 {
		t.Fatalf("got %+v, %v, %d posts; want Busy, no error, no post", res, err, f.posts.Load())
	}
}

const flushLockHelperEnv = "GUARDRAILHOOK_FLUSH_LOCK_HELPER_DIR"

// TestFlushLockHelperProcess is the dead flusher: run as a child, it takes the
// flush lock and exits without releasing it.
func TestFlushLockHelperProcess(t *testing.T) {
	dir := os.Getenv(flushLockHelperEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	lf, err := os.OpenFile(filepath.Join(dir, flushLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		os.Exit(2)
	}
	if syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

// TestFlush_ALockADeadProcessLeftDoesNotBlock: a flusher that died holding the
// lock leaves its lock file, fresh, behind; the next flush runs (#4302).
func TestFlush_ALockADeadProcessLeftDoesNotBlock(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())
	cmd := exec.Command(os.Args[0], "-test.run=^TestFlushLockHelperProcess$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), flushLockHelperEnv+"="+f.dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(f.dir, flushLockFile)); err != nil {
		t.Fatalf("the dead flusher left no lock file: %v", err)
	}
	res, err := Flush(context.Background(), f.cfg)
	if err != nil || res.Busy || res.Sent != 1 {
		t.Fatalf("got %+v, %v; want the row sent past a dead flusher's lock", res, err)
	}
}

// TestFlush_HeldSpoolLockReturnsByDeadline verifies that a flush waiting on a
// held spool lock respects the flush context deadline instead of blocking
// indefinitely in flock(LOCK_EX) (#4352).
func TestFlush_HeldSpoolLockReturnsByDeadline(t *testing.T) {
	f := newSinkFixture(t)
	f.spool(t, promptRedacted())

	lf, err := os.OpenFile(filepath.Join(f.dir, spoolLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lf.Close() })
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Flush(ctx, f.cfg)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got err=%v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Flush took %v with a 80ms deadline", elapsed)
	}
	if f.posts.Load() != 0 {
		t.Fatalf("got %d posts, want 0 while spool lock is held", f.posts.Load())
	}
}
