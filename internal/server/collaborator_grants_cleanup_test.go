package server

import (
	"errors"
	"sync"
	"testing"

	"github.com/footprintai/containarium/pkg/core/container"
)

// grantRemovals records the owners whose collaborator grants were removed.
type grantRemovals struct {
	mu     sync.Mutex
	owners []string
	err    error
}

func (g *grantRemovals) seam(_ *container.CollaboratorManager, owner string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.owners = append(g.owners, owner)
	return g.err
}

func (g *grantRemovals) got() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.owners...)
}

// boxToDelete is a daemon over a fake Incus holding alice's box.
func boxToDelete(t *testing.T) (*failedCreateHost, *grantRemovals) {
	t.Helper()
	h := newFailedCreateHost(t, true)
	h.instances[aliceBox] = true
	g := &grantRemovals{}
	h.s.removeGrantsFn = g.seam
	return h, g
}

// With no collaborator manager installed and no store expected (no Postgres)
// the delete cascade carries on rather than panic.
func TestRemoveCollaboratorGrants_NoManager(t *testing.T) {
	s := &ContainerServer{}
	ended := false
	s.removeCollaboratorGrants("alice", func() { ended = true })
	if !ended {
		t.Error("the removal does not end")
	}
}

// B2: deleting a box removes its collaborator grants, so a box later created
// under the same name does not inherit them.
func TestDeleteContainer_RemovesCollaboratorGrants(t *testing.T) {
	h, g := boxToDelete(t)
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := g.got(); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("grants removed for %v, want [alice]", got)
	}
}

// A failed grant removal does not fail the delete: the box is gone.
func TestDeleteContainer_GrantRemovalFailureDoesNotFailDelete(t *testing.T) {
	h, g := boxToDelete(t)
	g.err = errors.New("db down")
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(g.got()) != 1 {
		t.Fatalf("removal not attempted")
	}
}

// S1: a box deleted while the collaborator store is still pending (degraded
// start) is remembered, and its grants are removed when the store installs.
func TestDeleteContainer_GrantRemovalReplayedWhenStoreInstalls(t *testing.T) {
	h, g := boxToDelete(t)
	h.s.collaboratorsPending.Store(true)
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := g.got(); len(got) != 0 {
		t.Fatalf("removed %v with no manager installed", got)
	}
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	if got := g.got(); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("after install, grants removed for %v, want [alice]", got)
	}
	// Replayed once: a second install does not repeat it.
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	if got := g.got(); len(got) != 1 {
		t.Fatalf("replayed again: %v", got)
	}
}
