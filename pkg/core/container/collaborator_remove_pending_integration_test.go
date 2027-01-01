//go:build integration

package container

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
)

// A collaborator whose removal is not confirmed keeps its record, but has no
// access: nothing restores the jump account, and it is not a collaborator.
func TestPendingRemovalGrantsNothing(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping: this is access control.")
	}
	ctx := context.Background()
	store, err := collaborator.NewStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	const owner, user = "zzpend", "alice"
	box := owner + "-container"
	account := box + "-" + user
	_, _ = store.RemoveByContainer(ctx, box)
	t.Cleanup(func() { _, _ = store.RemoveByContainer(context.Background(), box) })
	if err := store.Add(ctx, &collaborator.Collaborator{ContainerName: box, OwnerUsername: owner,
		CollaboratorUsername: user, AccountName: account, SSHPublicKey: syncActiveKey}); err != nil {
		t.Fatal(err)
	}

	installed := recordAccounts(t)
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error { return nil }
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
	fake := &removeBackend{accountBackend: newAccountBackend(), execErr: errors.New("Instance is not running")}
	cm := NewCollaboratorManager(NewWithBackend(fake), store)

	if err := cm.RemoveCollaborator(owner, user); err == nil {
		t.Fatal("removal from a stopped box reported success")
	}
	row, err := store.Get(ctx, box, user)
	if err != nil || !row.RemovalPending {
		t.Fatalf("row = %+v, err = %v; want a row marked removal pending", row, err)
	}
	if _, err := cm.GetCollaborator(owner, user); !errors.Is(err, collaborator.ErrNotFound) {
		t.Errorf("GetCollaborator err = %v, want ErrNotFound", err)
	}
	cm.SyncCollaboratorAccounts(false, true)
	if len(*installed) != 0 {
		t.Errorf("sync restored access: %q", *installed)
	}
	boxes, err := cm.AccountBoxes()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := boxes[account]; ok {
		t.Errorf("account %q still has a box recorded", account)
	}
	if _, err := cm.AddCollaborator(owner, user, []string{syncActiveKey}, false, false); !errors.Is(err, ErrRemovalPending) {
		t.Errorf("add err = %v, want ErrRemovalPending", err)
	}

	// The retry, once the box runs, finishes the removal.
	fake.execErr = nil
	fake.accounts[account] = true
	if err := cm.RemoveCollaborator(owner, user); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, err := store.Get(ctx, box, user); !errors.Is(err, collaborator.ErrNotFound) {
		t.Errorf("after retry: %v, want ErrNotFound", err)
	}
}
