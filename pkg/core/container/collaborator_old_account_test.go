package container

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
)

// A deleted box's cleanup removes a collaborator's host account only if the
// grant it reads under the account lock is still the old box's (#4924).
func TestRemoveOldAccount(t *testing.T) {
	gone := time.Now()
	for name, tc := range map[string]struct {
		grantedAt       time.Time
		rowErr, lockErr error
		removed, failed bool
	}{
		"the old grant":                       {grantedAt: gone.Add(-time.Hour), removed: true},
		"granted again for a new box":         {grantedAt: gone.Add(time.Second)},
		"revoked since":                       {rowErr: collaborator.ErrNotFound},
		"the grant cannot be read":            {rowErr: errors.New("db down"), removed: true},
		"an add or remove has the account":    {lockErr: collaborator.ErrAccountBusy, failed: true},
		"no lock, but no other caller has it": {grantedAt: gone.Add(-time.Hour), lockErr: errors.New("no slot"), removed: true},
	} {
		t.Run(name, func(t *testing.T) {
			held, removed, unlocked := false, false, false
			prev := deleteJumpServerAccountFn
			t.Cleanup(func() { deleteJumpServerAccountFn = prev })
			deleteJumpServerAccountFn = func(string, bool) error { removed, unlocked = true, !held; return nil }
			cm := &CollaboratorManager{
				lockAccount: func(context.Context, string, string) (func(), error) {
					if errors.Is(tc.lockErr, collaborator.ErrAccountBusy) {
						return nil, tc.lockErr
					}
					held = true
					return func() { held = false }, tc.lockErr
				},
				getRow: func(context.Context, string, string) (*collaborator.Collaborator, error) {
					if tc.rowErr != nil {
						return nil, tc.rowErr
					}
					return &collaborator.Collaborator{CreatedAt: tc.grantedAt}, nil
				},
			}
			err := cm.removeOldAccount(&collaborator.Collaborator{ContainerName: "a-container", CollaboratorUsername: "bob", AccountName: "a-container-bob"}, gone)
			if removed != tc.removed || (err != nil) != tc.failed {
				t.Errorf("removed = %v, err = %v; want removed %v, an error %v", removed, err, tc.removed, tc.failed)
			}
			if unlocked {
				t.Error("the account was removed without the lock")
			}
			if held {
				t.Error("the lock is still held")
			}
		})
	}
}

// A grant is dated from the start of the add. If the box is deleted while the
// add runs, the cleanup then takes the grant for an old one.
func TestAddCollaborator_DatesTheGrantBeforeItsSteps(t *testing.T) {
	stubJumpAccount(t, func(string, string, string, bool) error { return nil })
	fake := newHangingBackend(t, "nothing hangs")
	var gone time.Time
	var row *collaborator.Collaborator
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rowsFor(),
		addRow:      func(_ context.Context, c *collaborator.Collaborator) error { row = c; return nil },
		lockAccount: func(context.Context, string, string) (func(), error) { gone = time.Now(); return func() {}, nil }}
	if _, err := cm.AddCollaborator(rbOwner, "alice", []string{testSSHKey}, false, false); err != nil {
		t.Fatal(err)
	}
	if row.CreatedAt.After(gone) {
		t.Error("the grant is dated after the box was gone")
	}
}
