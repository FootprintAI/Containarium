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
	// Cancel only once the caller is waiting, so the wait path is the one
	// that ends (not the up-front check).
	waitForLockRefs(t, &l, "alice/web", 2)
	cancel()
	err, ok := recvErr(t, done, "cancelled lock")
	if !ok {
		return
	}
	if !errors.Is(err, context.Canceled) {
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

	// A context that ends while the lock is granted: the grant is given back
	// and the caller gets the context error (the lock does not rely on the
	// caller's next step honouring the context).
	if r, err := l.lock(&endsAfterFirstCheck{Context: context.Background()}, "alice", "web"); err == nil {
		r()
		t.Error("a caller whose context ended at the grant kept the lock")
	} else if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if r, ok := l.tryLock("alice", "web"); !ok {
		t.Error("lock not given back after the post-grant check")
	} else {
		r()
	}

	l.mu.Lock()
	n := len(l.locks)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("%d lock entries left, want 0", n)
	}
}

// endsAfterFirstCheck reports no error on its first Err call and
// context.Canceled afterwards; its Done channel never closes. It stands for a
// context that ends exactly when the lock is granted.
type endsAfterFirstCheck struct {
	context.Context
	calls int
}

func (c *endsAfterFirstCheck) Err() error {
	c.calls++
	if c.calls == 1 {
		return nil
	}
	return context.Canceled
}
