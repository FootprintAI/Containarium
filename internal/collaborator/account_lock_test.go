package collaborator

import "testing"

// One key per account: stable across calls, and the separator keeps
// ("a-container", "b-c") and ("a-container-b", "c") apart.
func TestAccountLockKey(t *testing.T) {
	first, again := accountLockKey("owner-container", "alice"), accountLockKey("owner-container", "alice")
	if first != again {
		t.Fatal("key must be stable for one account")
	}
	if first == accountLockKey("owner-container", "bob") {
		t.Fatal("different collaborators must not share a key")
	}
	if accountLockKey("a-container", "b-c") == accountLockKey("a-container-b", "c") {
		t.Fatal("container and collaborator must not run together")
	}
}
