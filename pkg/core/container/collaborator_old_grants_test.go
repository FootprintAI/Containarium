package container

import (
	"context"
	"errors"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
)

// While a deleted box's collaborators are being removed, its owner has none and
// gets none, so the removal finds only old ones (#4924).
func TestOldGrants_NoneCountAndNoneIsAdded(t *testing.T) {
	accounts, rows := 0, 0
	stubJumpAccount(t, func(string, string, string, bool) error { accounts++; return nil })
	locked := false
	removing := ""
	cm := &CollaboratorManager{manager: &Manager{incus: newHangingBackend(t, "nothing hangs")}, getRow: rowsFor(),
		addRow: func(context.Context, *collaborator.Collaborator) error { rows++; return nil },
		lockAccount: func(context.Context, string, string) (func(), error) {
			locked = true
			return func() { locked = false }, nil
		}}
	cm.SetOldGrants(func(owner string) bool {
		// Asked last before the first step: the box may have been deleted, and
		// made again, while the add waited for the lock.
		return owner == removing && locked
	})
	add := func() error {
		_, err := cm.AddCollaborator(rbOwner, "alice", []string{testSSHKey}, false, false)
		return err
	}

	removing = rbOwner
	if err := add(); !errors.Is(err, ErrOldGrants) {
		t.Errorf("add while they are removed: %v, want ErrOldGrants", err)
	}
	if accounts != 0 || rows != 0 {
		t.Errorf("the refused add made %d account(s) and %d record(s)", accounts, rows)
	}
	locked = true
	if _, err := cm.GetCollaborator(rbOwner, "alice"); !errors.Is(err, collaborator.ErrNotFound) {
		t.Errorf("GetCollaborator while they are removed: %v, want ErrNotFound", err)
	}
	removing = "somebody-else"
	if err := add(); err != nil || accounts != 1 || rows != 1 {
		t.Errorf("add for another owner: %v, %d account(s), %d record(s)", err, accounts, rows)
	}
}
