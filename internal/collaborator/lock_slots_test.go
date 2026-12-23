package collaborator

import (
	"context"
	"errors"
	"testing"
	"time"
)

func grantLock(context.Context) (func(), error) { return func() {}, nil }

// takeSlots takes n slots for box and returns their unlocks.
func takeSlots(t *testing.T, s *lockSlots, box string, n int) []func() {
	t.Helper()
	unlocks := make([]func(), 0, n)
	for i := 0; i < n; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		unlock, err := s.lock(ctx, 0, box, grantLock)
		cancel()
		if err != nil {
			t.Fatalf("slot %d for %s: %v", i, box, err)
		}
		unlocks = append(unlocks, unlock)
	}
	return unlocks
}

// #4264: one box holds at most its share. Callers over it wait without taking
// a process slot, so another box still gets one at once.
func TestLockSlots_OneBoxCannotTakeEverySlot(t *testing.T) {
	s := newLockSlots(MaxLockConns, MaxLockConnsPerBox)
	holders := takeSlots(t, s, "a-container", MaxLockConnsPerBox)

	waiters := make(chan error, MaxLockConns)
	waitCtx, stopWaiters := context.WithCancel(context.Background())
	defer stopWaiters()
	for i := 0; i < MaxLockConns; i++ {
		go func() {
			_, err := s.lock(waitCtx, 0, "a-container", func(context.Context) (func(), error) {
				t.Error("box A got more slots than its share")
				return func() {}, nil
			})
			waiters <- err
		}()
	}

	for _, unlock := range takeSlots(t, s, "b-container", MaxLockConnsPerBox) {
		unlock()
	}
	stopWaiters()
	for i := 0; i < MaxLockConns; i++ {
		if err := <-waiters; !errors.Is(err, context.Canceled) {
			t.Errorf("waiter over the box's share: err = %v, want context.Canceled", err)
		}
	}
	for _, unlock := range holders {
		unlock()
	}
	assertNoSlotsHeld(t, s)
}

// The process-wide cap still holds across boxes, and the slot wait bounds the
// wait for it although ctx allows much longer.
func TestLockSlots_SlotWaitIsShorterThanCtx(t *testing.T) {
	s := newLockSlots(2, 1)
	held := append(takeSlots(t, s, "a-container", 1), takeSlots(t, s, "b-container", 1)...)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, box := range []string{"a-container", "c-container"} { // box share taken; process cap taken
		start := time.Now()
		if _, err := s.lock(ctx, 50*time.Millisecond, box, grantLock); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: err = %v, want a deadline error", box, err)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: waited %s for a slot, want about 50ms", box, took)
		}
	}
	for _, unlock := range held {
		unlock()
	}
	assertNoSlotsHeld(t, s)
}

// The slot wait covers the slot only: once a caller has one, the wait for the
// account lock itself runs under ctx.
func TestLockSlots_SlotWaitDoesNotBoundTheAccountLock(t *testing.T) {
	s := newLockSlots(1, 1)
	unlock, err := s.lock(context.Background(), 10*time.Millisecond, "a-container", func(ctx context.Context) (func(), error) {
		if _, ok := ctx.Deadline(); ok {
			t.Error("the account lock was given the slot wait's deadline")
		}
		return func() {}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	assertNoSlotsHeld(t, s)
}

// A failed or panicking lock and a repeated unlock leave no slot and no box
// entry behind.
func TestLockSlots_NothingLeftBehind(t *testing.T) {
	s := newLockSlots(2, 1)
	if _, err := s.lock(context.Background(), 0, "a-container", func(context.Context) (func(), error) {
		return nil, errors.New("connect refused")
	}); err == nil {
		t.Fatal("want the lock error")
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = s.lock(context.Background(), 0, "a-container", func(context.Context) (func(), error) { panic("boom") })
	}()
	unlock := takeSlots(t, s, "a-container", 1)[0]
	unlock()
	other := takeSlots(t, s, "a-container", 1)[0]
	unlock() // must not free the other holder's slot
	if len(s.process) != 1 {
		t.Errorf("process slots in use = %d, want 1 (the other holder)", len(s.process))
	}
	other()
	assertNoSlotsHeld(t, s)
}

func assertNoSlotsHeld(t *testing.T, s *lockSlots) {
	t.Helper()
	s.boxes.mu.Lock()
	defer s.boxes.mu.Unlock()
	if len(s.process) != 0 || len(s.boxes.inUse) != 0 {
		t.Errorf("left behind: %d process slots, %d box entries; want none", len(s.process), len(s.boxes.inUse))
	}
}
