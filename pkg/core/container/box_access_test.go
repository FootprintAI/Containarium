package container

import (
	"os"
	"path/filepath"
	"testing"
)

func redirectBoxAccess(t *testing.T, wrapper string) (records, sudoers string) {
	t.Helper()
	tmp := t.TempDir()
	oldDir, oldSudo, oldWrap, oldGroup := boxAccountDir, sudoersDir, wrapperPath, addToBoxGroup
	t.Cleanup(func() { boxAccountDir, sudoersDir, wrapperPath, addToBoxGroup = oldDir, oldSudo, oldWrap, oldGroup })
	boxAccountDir, sudoersDir = filepath.Join(tmp, "records"), tmp
	// No test here asks a real Incus whether a box exists.
	oldBox := tenantBoxExists
	t.Cleanup(func() { tenantBoxExists = oldBox })
	tenantBoxExists = func(string) (bool, error) { return false, nil }
	wrapperPath = filepath.Join(tmp, "containarium-shell")
	addToBoxGroup = func(string) error { return nil }
	if wrapper != "" {
		if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return boxAccountDir, sudoersDir
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func TestGrantBoxAccessKeepsOldWrapperEntryOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		wrapper string
		entry   bool
	}{
		"old wrapper": {"sudo incus exec x", true},
		"new wrapper": {"sudo /usr/local/bin/containariumd box-exec shell", false},
		"no wrapper":  {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			records, sudoers := redirectBoxAccess(t, tc.wrapper)
			if err := grantBoxAccess("alice", "alice-container"); err != nil {
				t.Fatal(err)
			}
			if !exists(filepath.Join(records, "alice")) {
				t.Error("no record")
			}
			if got := exists(filepath.Join(sudoers, "containarium-alice")); got != tc.entry {
				t.Errorf("per-account entry = %v, want %v", got, tc.entry)
			}
			if err := revokeBoxAccess("alice"); err != nil {
				t.Fatal(err)
			}
			if exists(filepath.Join(records, "alice")) || exists(filepath.Join(sudoers, "containarium-alice")) {
				t.Error("revoke left state behind")
			}
		})
	}
}

func TestBoxAccessNeverTouchesTheSharedRule(t *testing.T) {
	_, sudoers := redirectBoxAccess(t, "")
	shared := filepath.Join(sudoers, sharedSudoersName)
	_, daemonLine := accountSudoers("incus")
	if err := os.WriteFile(shared, []byte(daemonLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grantBoxAccess("incus", "incus-container"); err != nil {
		t.Fatal(err)
	}
	if err := revokeBoxAccess("incus"); err != nil {
		t.Fatal(err)
	}
	removeStaleAccountSudoers()
	if got, err := os.ReadFile(shared); err != nil || string(got) != daemonLine {
		t.Fatalf("shared rule changed: %q %v", got, err)
	}
}

func TestRemoveStaleAccountSudoersLeavesEditedFiles(t *testing.T) {
	_, sudoers := redirectBoxAccess(t, "")
	stale, line := accountSudoers("old")
	edited := filepath.Join(sudoers, "containarium-ops")
	for path, content := range map[string]string{stale: line, edited: "ops ALL=(root) NOPASSWD: ALL\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeStaleAccountSudoers()
	if exists(stale) || !exists(edited) {
		t.Fatalf("stale=%v edited=%v", exists(stale), exists(edited))
	}
}
