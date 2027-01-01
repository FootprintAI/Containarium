package container

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

type hangingLookup struct {
	removeBackend
	release chan struct{}
}

func (b *hangingLookup) GetContainer(string) (*incus.ContainerInfo, error) {
	<-b.release
	return nil, errors.New("released")
}

// removeWithin runs the removal and fails the test if it does not return.
func removeWithin(t *testing.T, cm *CollaboratorManager) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cm.RemoveCollaborator(rbOwner, "alice") }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the remove did not return within its bound")
		return nil
	}
}

func countJumpDeletes(t *testing.T) *int {
	t.Helper()
	n := new(int)
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error { *n++; return nil }
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
	return n
}

func unlockedAccount(context.Context, string, string) (func(), error) { return func() {}, nil }

// Revoking must not depend on the database: a mark that never answers is given
// up on, and the accounts are still removed.
func TestRemoveCollaborator_HungMarkStillRevokes(t *testing.T) {
	shrinkCollaboratorBounds(t, 5*time.Second, 5*time.Second, 100*time.Millisecond)
	jumpDeleted := countJumpDeletes(t)
	box := &removeBackend{accountBackend: newAccountBackend()}
	cm := &CollaboratorManager{manager: &Manager{incus: box}, lockAccount: unlockedAccount,
		markPending: func(ctx context.Context, _, _ string) error { <-ctx.Done(); return ctx.Err() },
		removeRow:   func(context.Context, string, string) error { return nil }}
	if err := removeWithin(t, cm); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if *jumpDeleted != 1 || box.userdels != 1 {
		t.Errorf("jump deletions, userdels = %d, %d; want 1 each", *jumpDeleted, box.userdels)
	}
}

// A box lookup that never answers neither blocks the host-side revocation nor
// holds the removal open.
func TestRemoveCollaborator_HungBoxLookupStillRevokes(t *testing.T) {
	shrinkCollaboratorBounds(t, 5*time.Second, 5*time.Second, 100*time.Millisecond)
	jumpDeleted := countJumpDeletes(t)
	box := &hangingLookup{release: make(chan struct{}),
		removeBackend: removeBackend{accountBackend: newAccountBackend(), execErr: errors.New("wedged")}}
	t.Cleanup(func() { close(box.release) })
	cm := &CollaboratorManager{manager: &Manager{incus: box}, lockAccount: unlockedAccount,
		markPending: func(context.Context, string, string) error { return nil },
		removeRow:   func(context.Context, string, string) error { t.Error("row removed"); return nil }}
	if err := removeWithin(t, cm); err == nil {
		t.Fatal("removal reported success")
	}
	if *jumpDeleted != 1 {
		t.Errorf("jump deletions = %d, want 1", *jumpDeleted)
	}
}

// A failed mark is tried again once the accounts have been dealt with, and an
// unrecorded removal says so.
func TestRemoveCollaborator_FailedMark(t *testing.T) {
	for _, tc := range []struct {
		name           string
		failures       int
		wantUnrecorded bool
	}{{"retried", 1, false}, {"never recorded", 2, true}} {
		t.Run(tc.name, func(t *testing.T) {
			countJumpDeletes(t)
			marks := 0
			box := &removeBackend{accountBackend: newAccountBackend(), execErr: errors.New("stopped")}
			cm := &CollaboratorManager{manager: &Manager{incus: box}, lockAccount: unlockedAccount,
				markPending: func(context.Context, string, string) error {
					if marks++; marks <= tc.failures {
						return errors.New("database blip")
					}
					return nil
				},
				removeRow: func(context.Context, string, string) error { return nil }}
			err := removeWithin(t, cm)
			if err == nil || marks != 2 {
				t.Fatalf("err = %v, marks = %d; want an error and 2 marks", err, marks)
			}
			if got := strings.Contains(err.Error(), "could not be recorded"); got != tc.wantUnrecorded {
				t.Errorf("err = %v, want unrecorded = %v", err, tc.wantUnrecorded)
			}
		})
	}
}
