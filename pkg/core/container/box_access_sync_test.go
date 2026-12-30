package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncBoxAccessRecordsOnlyManagedUnambiguousLogins(t *testing.T) {
	records, sudoers := redirectBoxAccess(t, "sudo incus exec x") // old wrapper
	grouped := map[string]bool{}
	addToBoxGroup = func(login string) error { grouped[login] = true; return nil }
	oldExists, oldShell := userExistsFn, boxUserShell
	t.Cleanup(func() { userExistsFn, boxUserShell = oldExists, oldShell })
	userExistsFn = func(string) bool { return true }
	boxUserShell = func(login string) (string, error) {
		if login == "operator" {
			return "/bin/bash", nil
		}
		return containerShellPath, nil
	}

	SyncBoxAccess(
		[]string{"alice-container", "x-container-y-container", "operator-container", "core-postgres"},
		map[string]string{"alice-container-bob": "alice-container"},
	)

	for login, want := range map[string]bool{
		"alice": true, "alice-container-bob": true, "x-container-y": false, "operator": false, "core-postgres": false,
	} {
		if exists(filepath.Join(records, login)) != want || grouped[login] != want {
			t.Errorf("%s: record/group = %v/%v, want %v", login, exists(filepath.Join(records, login)), grouped[login], want)
		}
		// The backfill never adds the old wrapper's broad entry.
		if exists(filepath.Join(sudoers, "containarium-"+login)) {
			t.Errorf("%s: backfill added a per-account sudoers entry", login)
		}
	}
	got, err := os.ReadFile(filepath.Join(records, "alice-container-bob"))
	if err != nil || strings.TrimSpace(string(got)) != "alice-container" {
		t.Errorf("collaborator record = %q, %v", got, err)
	}
}

func TestDeleteJumpServerAccountRevokesBoxAccess(t *testing.T) {
	records, _ := redirectBoxAccess(t, "")
	const login = "boxtest-no-such-user"
	if err := recordBoxAccess(login, login+"-container"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteJumpServerAccount(login, false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(records, login)) {
		t.Fatal("record left after the account was deleted")
	}
}

func TestSyncBoxAccessNewWrapperDropsOldEntriesAndSkipsDoubleNames(t *testing.T) {
	records, sudoers := redirectBoxAccess(t, "box-exec")
	oldExists, oldShell := userExistsFn, boxUserShell
	t.Cleanup(func() { userExistsFn, boxUserShell = oldExists, oldShell })
	userExistsFn = func(string) bool { return true }
	boxUserShell = func(string) (string, error) { return containerShellPath, nil }
	stale, line := accountSudoers("alice")
	if err := os.WriteFile(stale, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	SyncBoxAccess(
		[]string{"alice-container", "t-container-q-container", "t-container"},
		map[string]string{"t-container-q": "t-container"},
	)

	if exists(filepath.Join(sudoers, "containarium-alice")) {
		t.Error("old per-account entry left")
	}
	if exists(filepath.Join(records, "t-container-q")) {
		t.Error("recorded a name that means two boxes")
	}
}

// The narrowed entry an old-wrapper host was given goes too once the wrapper
// is new.
func TestSyncBoxAccessNewWrapperDropsNarrowedEntry(t *testing.T) {
	_, sudoers := redirectBoxAccess(t, "box-exec")
	stale, _ := accountSudoers("alice")
	if err := os.WriteFile(stale, []byte(tenantSudoersContent("alice")), 0o600); err != nil {
		t.Fatal(err)
	}

	SyncBoxAccess(nil, nil)

	if exists(filepath.Join(sudoers, "containarium-alice")) {
		t.Error("narrowed per-account entry left")
	}
}
