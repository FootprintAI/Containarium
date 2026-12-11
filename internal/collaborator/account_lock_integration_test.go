//go:build integration

package collaborator

import (
	"context"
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
