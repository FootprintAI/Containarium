package container

import (
	"errors"
	"testing"
	"time"
)

func stubTenantGroup(t *testing.T, join func(string) (bool, error), remove func(string)) {
	t.Helper()
	prevJoin, prevRemove := joinTenantGroupFn, removeNewJumpAccountFn
	joinTenantGroupFn, removeNewJumpAccountFn = join, remove
	t.Cleanup(func() { joinTenantGroupFn, removeNewJumpAccountFn = prevJoin, prevRemove })
}

// The group join takes the same passwd/group locks as useradd, so within the
// daemon it waits for useraddMu like useradd does.
func TestJoinTenantGroup_SerializedWithUseradd(t *testing.T) {
	joined := make(chan struct{})
	stubTenantGroup(t, func(string) (bool, error) { close(joined); return false, nil }, func(string) {})
	useraddMu.Lock()
	done := make(chan error, 1)
	go func() { done <- joinTenantGroup("alice") }()
	select {
	case <-joined:
		useraddMu.Unlock()
		t.Fatal("joined while useraddMu was held")
	case <-time.After(100 * time.Millisecond):
	}
	useraddMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A new account that cannot join an active block is removed again, so no
// tenant account exists outside the block; an existing account is left as it
// is (it may be serving a box) and the error is returned.
func TestJoinTenantGroupOrRollBack(t *testing.T) {
	joinErr := errors.New("usermod: cannot lock /etc/group")
	for _, tt := range []struct {
		name        string
		active      bool
		err         error
		created     bool
		wantErr     bool
		wantRemoved bool
	}{
		{name: "joined", created: true},
		{name: "new account, block active, join fails", active: true, err: joinErr, created: true, wantErr: true, wantRemoved: true},
		{name: "existing account, block active, join fails", active: true, err: joinErr, wantErr: true},
		{name: "block not applied, join fails", err: joinErr, created: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			removed := false
			stubTenantGroup(t,
				func(string) (bool, error) { return tt.active, tt.err },
				func(string) { removed = true })
			err := joinTenantGroupOrRollBack("alice", tt.created)
			if (err != nil) != tt.wantErr || removed != tt.wantRemoved {
				t.Fatalf("err = %v removed = %v, want err %v removed %v", err, removed, tt.wantErr, tt.wantRemoved)
			}
		})
	}
}
