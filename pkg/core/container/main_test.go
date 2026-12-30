package container

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps the keyless create path (#2489) from running host useradd in
// unit tests: every test that creates a box without SSH keys would otherwise
// hit the real EnsureJumpServerAccount. Tests that care stub it themselves.
func TestMain(m *testing.M) {
	ensureJumpServerAccountFn = func(string) error { return nil }
	// A failed create now removes the host account it made (#2850). No test may
	// reach the real id/userdel: report every account as pre-existing (so none
	// is removed) unless a test stubs the lifecycle itself.
	userExistsFn = func(string) bool { return true }
	deleteJumpServerAccountFn = func(string, bool) error { return nil }
	// No test may write the host's box records, groups or sudoers entries.
	tmp, err := os.MkdirTemp("", "box-access-*")
	if err != nil {
		panic(err)
	}
	boxAccountDir, sudoersDir = filepath.Join(tmp, "records"), tmp
	wrapperPath = filepath.Join(tmp, "containarium-shell")
	addToBoxGroup = func(string) error { return nil }
	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}
