package server

import "testing"

// With no collaborator manager installed (no store, or the late install still
// pending) the delete cascade must carry on rather than panic.
func TestRemoveCollaboratorGrants_NoManager(t *testing.T) {
	s := &ContainerServer{}
	s.removeCollaboratorGrants("alice")
}
