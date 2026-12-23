package app

import (
	"context"
	"errors"
	"testing"
)

func TestAppLocks(t *testing.T) {
	var l appLocks
	release, err := l.lock(context.Background(), "alice", "web")
	if err != nil {
		t.Fatalf("lock: %v", err)
	}

	// A wait that is cancelled returns the context error and never takes the lock.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		r, err := l.lock(ctx, "alice", "web")
		if err == nil {
			r()
		}
		done <- err
	}()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled lock = %v, want context.Canceled", err)
	}

	// A busy lock is refused at once by tryLock; another key is not affected.
	if _, ok := l.tryLock("alice", "web"); ok {
		t.Error("tryLock took a held lock")
	}
	other, ok := l.tryLock("alice", "web2")
	if !ok {
		t.Fatal("tryLock on another key was refused")
	}
	other()

	release()
	again, ok := l.tryLock("alice", "web")
	if !ok {
		t.Fatal("lock not released")
	}
	again()

	// An already-cancelled caller never takes even a free lock. (Without the
	// up-front check select picks at random between two ready cases.)
	gone, stop := context.WithCancel(context.Background())
	stop()
	for i := 0; i < 64; i++ {
		if r, err := l.lock(gone, "alice", "web"); err == nil {
			r()
			t.Fatal("a cancelled caller took a free lock")
		}
	}

	l.mu.Lock()
	n := len(l.locks)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("%d lock entries left, want 0", n)
	}
}
