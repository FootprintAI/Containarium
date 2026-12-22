//go:build integration

package collaborator

import (
	"context"
	"errors"
	"testing"
	"time"
)

// #4205: the account lock holds across stores, as it must across processes (a
// daemon and a local CLI run each open their own), and is released by unlock or
// by the holder's session ending.
func TestCollaboratorStore_AccountLockSpansStores(t *testing.T) {
	daemon := collabStore(t)
	cli := collabStore(t)

	tryLock := func(s *Store, user string) (func(), error) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return s.LockAccount(ctx, "alice-container", user)
	}

	unlock, err := tryLock(daemon, "bob")
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if _, err := tryLock(cli, "bob"); err == nil {
		t.Fatal("a second store took an account lock that is held")
	}
	other, err := tryLock(cli, "carol")
	if err != nil {
		t.Fatalf("another account's lock must not wait: %v", err)
	}
	other()

	unlock()
	unlock() // idempotent
	again, err := tryLock(cli, "bob")
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	again()

	// A wait that times out leaves nothing held behind it.
	held, err := tryLock(daemon, "bob")
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	if _, err := tryLock(cli, "bob"); err == nil {
		t.Fatal("a second store took an account lock that is held")
	}
	held()
	final, err := tryLock(daemon, "bob")
	if err != nil {
		t.Fatalf("lock after a timed-out wait elsewhere: %v", err)
	}
	final()
}

// #4264: how a remove takes the lock when the box's slots are all busy.
func TestCollaboratorStore_LockAccountForRemove(t *testing.T) {
	const slotWait = 50 * time.Millisecond
	daemon, cli := collabStore(t), collabStore(t)
	take := func(s *Store, box, user string) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		unlock, err := s.LockAccount(ctx, box, user)
		if err != nil {
			t.Fatalf("lock %s on %s: %v", user, box, err)
		}
		return unlock
	}
	forRemove := func(user string, wait time.Duration) (func(), error) {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		return daemon.LockAccountForRemove(ctx, slotWait, "box-container", user)
	}

	// Both slots busy with other accounts: the remove goes on without the
	// database lock, but an add of its account in this process waits for it.
	bob, carol := take(daemon, "box-container", "bob"), take(daemon, "box-container", "carol")
	unlock, err := forRemove("alice", 5*time.Second)
	if err == nil || errors.Is(err, ErrAccountBusy) || unlock == nil {
		t.Fatalf("free account, no slot: unlock set = %v, err = %v; want an unlock and the slot error", unlock != nil, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	if _, err := daemon.LockAccount(ctx, "box-container", "alice"); !errors.Is(err, ErrAccountBusy) {
		t.Errorf("an add beside the remove: err = %v, want ErrAccountBusy", err)
	}
	cancel()
	unlock()

	// The account itself is busy, in this process or in another one (a second
	// store has its own in-process state): the remove does not go on.
	if _, err := forRemove("bob", 500*time.Millisecond); !errors.Is(err, ErrAccountBusy) {
		t.Errorf("account busy in this process: err = %v, want ErrAccountBusy", err)
	}
	carol()
	bob()
	other := take(cli, "box-container", "alice")
	bob = take(daemon, "box-container", "bob")
	if _, err := forRemove("alice", 500*time.Millisecond); !errors.Is(err, ErrAccountBusy) {
		t.Errorf("account busy in another process, no slot: err = %v, want ErrAccountBusy", err)
	}
	bob()
	if _, err := forRemove("alice", 500*time.Millisecond); !errors.Is(err, ErrAccountBusy) {
		t.Errorf("account busy in another process, slot free: err = %v, want ErrAccountBusy", err)
	}

	// It gets the lock once the holder is done.
	bob = take(daemon, "box-container", "bob")
	time.AfterFunc(300*time.Millisecond, func() { other() })
	unlock, err = forRemove("alice", 10*time.Second)
	if err != nil {
		t.Fatalf("after the other process's add ended: %v", err)
	}
	unlock()
	bob()
}
