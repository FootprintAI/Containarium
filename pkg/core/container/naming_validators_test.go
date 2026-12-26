package container

import (
	"strings"
	"testing"
)

// The collaborator creation validator shares pkg/core/naming's rule (#3630).
func TestCreationValidatorsRejectContainerNaming(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"valid", "owner-a", true},
		{"infix", "a-container-b", false},
		{"suffix", "a-container", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isValidCollaboratorUsername(tt.in); got != tt.want {
				t.Errorf("isValidCollaboratorUsername(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// The refusal comes before anything is created, and says what is wrong (#4667).
func TestAddCollaboratorRefusesContainerPrefix(t *testing.T) {
	_, err := (&CollaboratorManager{}).AddCollaborator("alice", "container-bob", []string{"ssh-ed25519 AAAA bob"}, false, false)
	if err == nil || !strings.Contains(err.Error(), `must not start with "container-"`) {
		t.Fatalf("AddCollaborator = %v, want a refusal that names the prefix", err)
	}
}

// Cleanup and lookup paths keep accepting existing colliding names, so they
// stay deletable.
func TestIsValidUsernameStillAcceptsExistingNames(t *testing.T) {
	if !isValidUsername("a-container-b") || !isValidUsername("a-container") {
		t.Fatal("isValidUsername must keep accepting existing names for cleanup")
	}
}
