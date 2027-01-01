package container

import (
	"errors"
	"testing"
)

// stubEnsureJumpAccount replaces the host-side ensure seam for one test.
// Not parallel-safe (package-level seam), same as stubJumpAccount.
func stubEnsureJumpAccount(t *testing.T, ensure func(username string) error) {
	t.Helper()
	prev := ensureJumpServerAccountFn
	ensureJumpServerAccountFn = ensure
	t.Cleanup(func() { ensureJumpServerAccountFn = prev })
}

// TestCreate_NoSSHKeysStillCreatesJumpAccount pins #2489: a box created with
// no SSH keys (e.g. by a hosted control plane for a user who registered none
// and connects with a certificate) must still get its host-side jump-server
// account. Without it the sentinel has nothing to route to and every later
// add-key fails with "host user does not exist".
func TestCreate_NoSSHKeysStillCreatesJumpAccount(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var ensured []string
	stubEnsureJumpAccount(t, func(u string) error { ensured = append(ensured, u); return nil })
	stubJumpAccount(t, func(string, string, string, bool) error {
		t.Error("key-seeded CreateJumpServerAccount must not run when there are no keys")
		return nil
	})

	m := NewWithBackend(&stagesBackend{})
	opts := stagesOpts() // no SSHKeys
	if _, err := m.Create(opts); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(ensured) != 1 || ensured[0] != opts.Username {
		t.Fatalf("EnsureJumpServerAccount calls = %v, want exactly [%q]", ensured, opts.Username)
	}
}

// TestCreate_NoSSHKeysJumpAccountFailureFailsCreate: the keyless path keeps the
// same error contract as the keyed one — a failed account fails the create and
// cleans the container up, instead of reporting success on an unreachable box.
func TestCreate_NoSSHKeysJumpAccountFailureFailsCreate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	stubEnsureJumpAccount(t, func(string) error { return errors.New("useradd exploded") })

	backend := &stagesBackend{}
	m := NewWithBackend(backend)
	if _, err := m.Create(stagesOpts()); err == nil {
		t.Fatal("Create succeeded despite a failed jump account")
	}
	if backend.deleteCalls == 0 {
		t.Error("failed jump account did not clean up the container")
	}
}

// While the host account of the user's deleted box is being removed, a create
// neither uses it nor waits for it, and does not remove it if it fails (#4924).
func TestCreate_LeavesAHostAccountBeingRemovedAlone(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, keys := range [][]string{nil, {testSSHKey}} {
		touched := 0
		stubEnsureJumpAccount(t, func(string) error { touched++; return nil })
		stubJumpAccount(t, func(string, string, string, bool) error { touched++; return nil })
		m := NewWithBackend(&stagesBackend{})
		busy := true
		m.SetHostAccountBusy(func(string) bool { return busy })
		opts := stagesOpts()
		opts.SSHKeys = keys
		if _, err := m.Create(opts); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if touched != 0 {
			t.Errorf("%d key(s): the create used the account being removed", len(keys))
		}
		busy = false
		if _, err := m.Create(opts); err != nil {
			t.Fatalf("Create once it is removed: %v", err)
		}
		if touched != 1 {
			t.Errorf("%d key(s): account steps once it is removed = %d, want 1", len(keys), touched)
		}
	}
}

// The removal ends just after the create asked about it. The account the create
// then makes is its own, so it goes with a create that fails.
func TestCreate_AnAccountWhoseRemovalJustEndedIsNotKept(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prevExists, prevDelete := userExistsFn, deleteJumpServerAccountFn
	t.Cleanup(func() { userExistsFn, deleteJumpServerAccountFn = prevExists, prevDelete })
	exists, removed := true, 0
	userExistsFn = func(string) bool { return exists }
	deleteJumpServerAccountFn = func(string, bool) error { removed++; return nil }
	stubEnsureJumpAccount(t, func(string) error { return errors.New("useradd exploded") })

	m := NewWithBackend(&stagesBackend{})
	m.SetHostAccountBusy(func(string) bool { exists = false; return false })
	if _, err := m.Create(stagesOpts()); err == nil {
		t.Fatal("Create succeeded despite a failed jump account")
	}
	if removed != 1 {
		t.Errorf("the failed create removed its account %d times, want once", removed)
	}
}
