//go:build integration

package server

import (
	"context"
	"os"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
)

// A collaborator pending removal may not use a key on the box.
func TestCollaboratorRows_PendingRemovalIsNotACollaborator(t *testing.T) {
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
	const box = "zzrows-container"
	_, _ = store.RemoveByContainer(ctx, box)
	t.Cleanup(func() { _, _ = store.RemoveByContainer(context.Background(), box) })
	if err := store.Add(ctx, &collaborator.Collaborator{ContainerName: box, OwnerUsername: "zzrows",
		CollaboratorUsername: "alice", AccountName: box + "-alice", SSHPublicKey: "ssh-ed25519 AAAA"}); err != nil {
		t.Fatal(err)
	}
	rows := collaboratorRows{store: store}
	for _, want := range []bool{true, false} {
		ok, err := rows.CollaboratorExists(ctx, box, "alice")
		if err != nil || ok != want {
			t.Fatalf("CollaboratorExists = %v, %v; want %v", ok, err, want)
		}
		if err := store.MarkRemovalPending(ctx, box, "alice"); err != nil {
			t.Fatal(err)
		}
	}
}
