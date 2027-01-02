//go:build integration

package server

import (
	"context"
	"os"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/container"
)

// realGrantStore opens the collaborator store on CONTAINARIUM_TEST_DSN with
// alice's box cleared before and after.
func realGrantStore(t *testing.T) *collaborator.Store {
	t.Helper()
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset. Failing rather than skipping — a skipped test looks exactly like a passing one.")
	}
	ctx := context.Background()
	st, err := collaborator.NewStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	clear := func() {
		if _, err := st.RemoveByContainer(ctx, aliceBox); err != nil {
			t.Fatalf("clear rows: %v", err)
		}
	}
	clear()
	t.Cleanup(func() { clear(); st.Close() })
	return st
}

// grantBob writes a grant for bob on alice's box. The host account is named
// in the row only; none exists on the test host, so the removal's userdel step
// finds nothing to do.
func grantBob(t *testing.T, st *collaborator.Store) {
	t.Helper()
	if err := st.Add(context.Background(), &collaborator.Collaborator{
		ContainerName:        aliceBox,
		OwnerUsername:        "alice",
		CollaboratorUsername: "bob",
		AccountName:          "alice-container-bob",
		SSHPublicKey:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGrantCleanupTestKeyNotARealOneXXXXXXXXXX bob",
		CreatedBy:            "alice",
	}); err != nil {
		t.Fatalf("add grant: %v", err)
	}
}

// wantNoInheritedGrants asserts the grants a box created again as alice's
// would read are gone.
func wantNoInheritedGrants(t *testing.T, cm *container.CollaboratorManager, st *collaborator.Store) {
	t.Helper()
	rows, err := st.List(context.Background(), aliceBox)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("%d grant row(s) survived the delete", len(rows))
	}
	again, err := cm.ListCollaborators("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("a re-created alice box would inherit %d collaborator(s)", len(again))
	}
}

// B2 against Postgres: DeleteContainer removes the box's collaborator rows.
func TestDeleteContainer_RemovesCollaboratorRowsInPostgres(t *testing.T) {
	st := realGrantStore(t)
	h := newFailedCreateHost(t, true)
	h.instances[aliceBox] = true
	cm := container.NewCollaboratorManager(h.s.GetManager(), st)
	h.s.SetCollaboratorManager(cm)
	grantBob(t, st)
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	wantNoInheritedGrants(t, cm, st)
}

// S1 against Postgres: a delete while the store is pending is replayed when
// it installs.
func TestDeleteContainer_PendingStoreReplaysRowRemovalInPostgres(t *testing.T) {
	st := realGrantStore(t)
	h := newFailedCreateHost(t, true)
	h.instances[aliceBox] = true
	grantBob(t, st)
	h.s.collaboratorsPending.Store(true)
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if rows, _ := st.List(context.Background(), aliceBox); len(rows) != 1 {
		t.Fatalf("rows changed with no store installed: %d", len(rows))
	}
	cm := container.NewCollaboratorManager(h.s.GetManager(), st)
	h.s.SetCollaboratorManager(cm)
	wantNoInheritedGrants(t, cm, st)
}
