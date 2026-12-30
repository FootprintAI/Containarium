//go:build !windows

package container

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// stubAccountTools puts stand-ins for the host account commands on PATH and
// returns the file their invocations are logged to.
func stubAccountTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	for name, body := range map[string]string{
		"id":        "",
		"usermod":   "",
		"groupadd":  "",
		"useradd":   "",
		"flock":     "",
		"systemctl": "",
		"getent":    `echo "$2:*:1:0:99999:7:::"`,
	} {
		script := "#!/bin/sh\necho \"" + name + " $*\" >> '" + calls + "'\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { // #nosec G306 -- test stub
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return calls
}

func readRecord(t *testing.T, records, login string) string {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(records, login))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(got))
}

func TestAddToBoxGroupCreatesGroupAndAddsLogin(t *testing.T) {
	prev := accountLockRunFn
	t.Cleanup(func() { accountLockRunFn = prev })
	var calls []string
	accountLockRunFn = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	if err := joinBoxGroup("alice"); err != nil {
		t.Fatal(err)
	}
	want := []string{"groupadd -f -r containarium-box", "usermod -aG containarium-box alice"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
}

// A collaborator account's box is the one passed in, not one named after it.
func TestCreateJumpServerAccountGrantsTheGivenBox(t *testing.T) {
	records, _ := redirectBoxAccess(t, "")
	withTestHomeRoot(t, t.TempDir(), func(string) bool { return true })
	stubAccountTools(t)
	const login = "boxtest-owner-container-bob"
	if err := CreateJumpServerAccount(login, "boxtest-owner-container", validTestKey1, false); err != nil {
		t.Fatal(err)
	}
	if got := readRecord(t, records, login); got != "boxtest-owner-container" {
		t.Fatalf("record = %q", got)
	}
}

func TestEnsureJumpServerAccountGrantsOwnBox(t *testing.T) {
	records, _ := redirectBoxAccess(t, "")
	withTestHomeRoot(t, t.TempDir(), func(string) bool { return true })
	stubAccountTools(t)
	const login = "boxtest-ensure"
	if err := EnsureJumpServerAccount(login); err != nil {
		t.Fatal(err)
	}
	if got := readRecord(t, records, login); got != login+"-container" {
		t.Fatalf("record = %q", got)
	}
}

// The path that runs useradd grants too, not only the existing-account one.
func TestCreateJumpServerAccountGrantsOnNewAccount(t *testing.T) {
	records, _ := redirectBoxAccess(t, "")
	withTestHomeRoot(t, t.TempDir(), func(string) bool { return false })
	calls := stubAccountTools(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(calls), "id"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- test stub
		t.Fatal(err)
	}
	const login = "boxtest-new"
	if err := CreateJumpServerAccount(login, login+"-container", validTestKey1, false); err != nil {
		t.Fatal(err)
	}
	if got := readRecord(t, records, login); got != login+"-container" {
		t.Fatalf("record = %q", got)
	}
	if log, err := os.ReadFile(calls); err != nil || !strings.Contains(string(log), "useradd ") {
		t.Fatalf("useradd not run: %q %v", log, err)
	}
}

func TestAccountBoxesLeavesOutAmbiguousNames(t *testing.T) {
	got := accountBoxes([][2]string{
		{"a-container-b", "a-container"},
		{"c-container-d", "c-container"},
		{"c-container-d", "other-container"},
	})
	if len(got) != 1 || got["a-container-b"] != "a-container" {
		t.Fatalf("got %v", got)
	}
}

// Rolling back a new account takes its box record with it.
func TestRemoveNewJumpAccountRevokesBoxRecord(t *testing.T) {
	records, _ := redirectBoxAccess(t, "")
	stubRemoval(t, func(string, ...string) error { return nil })
	if err := recordBoxAccess("boxtest-rollback", "boxtest-rollback-container"); err != nil {
		t.Fatal(err)
	}
	if err := removeNewJumpAccount("boxtest-rollback"); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(records, "boxtest-rollback")) {
		t.Fatal("record left after rollback")
	}
}
