package container

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/lxc/incus/v7/shared/api"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// removeBackend is a box in which deleting the account can be made to fail.
type removeBackend struct {
	*accountBackend
	execErr   error // every in-box command fails with this (a stopped box)
	userdelEr error // userdel fails and the account stays
	lookupErr error // looking the box up fails
}

func (b *removeBackend) Exec(c string, command []string) error {
	if b.execErr != nil {
		return b.execErr
	}
	if b.userdelEr != nil && boxStep(command)[0] == "userdel" {
		return b.userdelEr
	}
	return b.accountBackend.Exec(c, command)
}

func (b *removeBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	if b.lookupErr != nil {
		return nil, b.lookupErr
	}
	return b.accountBackend.GetContainer(name)
}

// A removal is done only when both accounts are confirmed gone. Otherwise it
// fails and keeps the record, marked so nothing restores the access.
func TestRemoveCollaborator_SuccessOnlyWhenConfirmed(t *testing.T) {
	stopped := errors.New("Instance is not running")
	notFound := api.StatusErrorf(http.StatusNotFound, "Instance not found")
	jumpFails := errors.New("userdel: account is in use")
	cases := []struct {
		name     string
		box      removeBackend
		jumpErr  error
		wantDone bool
	}{
		{name: "both accounts deleted", wantDone: true},
		{name: "box is stopped", box: removeBackend{execErr: stopped}},
		{name: "userdel fails in the box", box: removeBackend{userdelEr: &incus.ExitError{Code: 1}}},
		{name: "jump account stays", jumpErr: jumpFails},
		{name: "box cannot be looked up", box: removeBackend{execErr: stopped, lookupErr: errors.New("socket down")}},
		{name: "box no longer exists", box: removeBackend{execErr: notFound, lookupErr: notFound}, wantDone: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jumpTried, marked, removed := 0, 0, 0
			prev := deleteJumpServerAccountFn
			deleteJumpServerAccountFn = func(string, bool) error { jumpTried++; return tc.jumpErr }
			t.Cleanup(func() { deleteJumpServerAccountFn = prev })

			box := tc.box
			box.accountBackend = newAccountBackend()
			box.accounts[rbAccount] = true
			cm := &CollaboratorManager{manager: &Manager{incus: &box},
				markPending: func(context.Context, string, string) error { marked++; return nil },
				removeRow:   func(context.Context, string, string) error { removed++; return nil },
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}

			err := cm.RemoveCollaborator(rbOwner, "alice")
			if done := err == nil; done != tc.wantDone {
				t.Errorf("err = %v, want done = %v", err, tc.wantDone)
			}
			wantRemoved := 0
			if tc.wantDone {
				wantRemoved = 1
			}
			if removed != wantRemoved {
				t.Errorf("row removals = %d, want %d", removed, wantRemoved)
			}
			if marked != 1 || jumpTried != 1 {
				t.Errorf("marks, jump deletions = %d, %d; want 1 each", marked, jumpTried)
			}
		})
	}
}
