//go:build integration

package container

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
)

// The cleanup after a box's deletion removes its collaborators completely:
// every record and every host account, whatever the record's date is and
// whoever holds an account lock, and without waiting for one.
func TestRemoveAllCollaborators_RemovesEveryRecordAndAccount(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping: this is access control.")
	}
	ctx := context.Background()
	const owner, box = "zzall", "zzall-container"
	for name, tc := range map[string]struct {
		dated  time.Duration
		locked bool
	}{
		"added before":                  {dated: -time.Hour},
		"dated later than the deletion": {dated: time.Hour},
		"the account lock is held":      {dated: -time.Hour, locked: true},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := collaborator.NewStore(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(store.Close)
			_, _ = store.RemoveByContainer(ctx, box)
			t.Cleanup(func() { _, _ = store.RemoveByContainer(context.Background(), box) })
			for _, user := range []string{"bob", "carol"} {
				if err := store.Add(ctx, &collaborator.Collaborator{ContainerName: box, OwnerUsername: owner,
					CollaboratorUsername: user, AccountName: box + "-" + user, SSHPublicKey: syncActiveKey,
					CreatedAt: time.Now().Add(tc.dated)}); err != nil {
					t.Fatal(err)
				}
				if tc.locked {
					unlock, err := store.LockAccount(ctx, box, user)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(unlock)
				}
			}
			removed := make(chan string, 2)
			prev := deleteJumpServerAccountFn
			deleteJumpServerAccountFn = func(account string, _ bool) error { removed <- account; return nil }
			t.Cleanup(func() { deleteJumpServerAccountFn = prev })

			done := make(chan error, 1)
			go func() { done <- NewCollaboratorManager(nil, store).RemoveAllCollaborators(owner) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("the removal waits for the account lock")
			}
			var accounts []string
			for len(removed) > 0 {
				accounts = append(accounts, <-removed)
			}
			slices.Sort(accounts)
			if !slices.Equal(accounts, []string{box + "-bob", box + "-carol"}) {
				t.Errorf("host accounts removed: %q, want both", accounts)
			}
			if rows, err := store.List(ctx, box); err != nil || len(rows) != 0 {
				t.Errorf("%d record(s) left (%v), want none", len(rows), err)
			}
		})
	}
}
