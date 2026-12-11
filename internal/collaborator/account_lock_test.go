package collaborator

import (
	"context"
	"errors"
	"testing"
	"time"
)

// One key per account: stable across calls, and the separator keeps
// ("a-container", "b-c") and ("a-container-b", "c") apart.
func TestAccountLockKey(t *testing.T) {
	first, again := accountLockKey("owner-container", "alice"), accountLockKey("owner-container", "alice")
	if first != again {
		t.Fatal("key must be stable for one account")
	}
	if first == accountLockKey("owner-container", "bob") {
		t.Fatal("different collaborators must not share a key")
	}
	if accountLockKey("a-container", "b-c") == accountLockKey("a-container-b", "c") {
		t.Fatal("container and collaborator must not run together")
	}
}

// #4259: the lock-connection slot is given back exactly once on every path, so
// the cap never shrinks for good and a double unlock never frees a slot that
// another holder is using. Each case runs against a cap of one: if the slot
// leaked, the take after it would time out.
func TestLockWithSlot_ReleasesTheSlotOnEveryPath(t *testing.T) {
	ok := func(context.Context) (func(), error) { return func() {}, nil }

	cases := []struct {
		name string
		run  func(t *testing.T, slots chan struct{})
	}{
		{"lock fails", func(t *testing.T, slots chan struct{}) {
			_, err := lockWithSlot(context.Background(), slots, func(context.Context) (func(), error) {
				return nil, errors.New("connect refused")
			})
			if err == nil {
				t.Fatal("want the lock error")
			}
		}},
		{"lock panics", func(t *testing.T, slots chan struct{}) {
			defer func() {
				if recover() == nil {
					t.Fatal("want the panic to reach the caller")
				}
			}()
			_, _ = lockWithSlot(context.Background(), slots, func(context.Context) (func(), error) { panic("boom") })
		}},
		{"unlock", func(t *testing.T, slots chan struct{}) {
			unlock, err := lockWithSlot(context.Background(), slots, ok)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
		}},
		{"unlock twice", func(t *testing.T, slots chan struct{}) {
			unlock, err := lockWithSlot(context.Background(), slots, ok)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			// Another holder takes the slot; a second unlock must not free it.
			other, err := lockWithSlot(context.Background(), slots, ok)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { unlock(); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("second unlock blocked")
			}
			if len(slots) != 1 {
				t.Fatalf("slots in use after a second unlock = %d, want 1 (the other holder)", len(slots))
			}
			other()
		}},
		{"inner unlock panics", func(t *testing.T, slots chan struct{}) {
			unlock, err := lockWithSlot(context.Background(), slots, func(context.Context) (func(), error) {
				return func() { panic("close failed") }, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer func() { _ = recover() }()
				unlock()
			}()
		}},
		{"wait for a slot times out", func(t *testing.T, slots chan struct{}) {
			holder, err := lockWithSlot(context.Background(), slots, ok)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			called := false
			if _, err := lockWithSlot(ctx, slots, func(context.Context) (func(), error) {
				called = true
				return func() {}, nil
			}); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want a deadline error", err)
			}
			if called {
				t.Fatal("a caller that never got a slot must not open a lock connection")
			}
			holder()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			slots := make(chan struct{}, 1)
			tc.run(t, slots)
			if len(slots) != 0 {
				t.Fatalf("slots in use after %q = %d, want 0", tc.name, len(slots))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			unlock, err := lockWithSlot(ctx, slots, ok)
			if err != nil {
				t.Fatalf("slot not given back after %q: %v", tc.name, err)
			}
			unlock()
		})
	}
}

// A holder keeps its slot until it unlocks: with the cap reached, the next
// caller waits instead of opening a connection.
func TestLockWithSlot_HolderKeepsItsSlot(t *testing.T) {
	slots := make(chan struct{}, 1)
	ok := func(context.Context) (func(), error) { return func() {}, nil }
	unlock, err := lockWithSlot(context.Background(), slots, ok)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := lockWithSlot(ctx, slots, ok); err == nil {
		t.Fatal("a caller over the cap got a slot")
	}
	unlock()
}
