package container

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func useTempSudoers(t *testing.T, check func(string) error) string {
	t.Helper()
	dir := t.TempDir()
	oldDir, oldCheck := tenantSudoersDir, visudoCheck
	tenantSudoersDir, visudoCheck = dir, check
	t.Cleanup(func() { tenantSudoersDir, visudoCheck = oldDir, oldCheck })
	return dir
}

func TestTenantContainerName(t *testing.T) {
	for login, want := range map[string]string{
		"alice":                     "alice-container",
		"alice-container-bob":       "alice-container",
		"a-b":                       "a-b-container",
		"x-container-y-container-z": "x-container-y-container",
	} {
		if got := tenantContainerName(login); got != want {
			t.Errorf("tenantContainerName(%q) = %q, want %q", login, got, want)
		}
	}
}

func TestTenantSudoersContent_OnlyOwnContainerAndNoBareIncus(t *testing.T) {
	got := tenantSudoersContent("alice")
	for _, want := range []string{
		"alice ALL=(root) NOPASSWD: ",
		"/usr/bin/incus info alice-container,",
		"/usr/bin/incus start alice-container,",
		"/usr/bin/incus exec alice-container *,",
		"/usr/bin/incus config set alice-container user.containarium.last_started_at *,",
		"/usr/bin/incus config unset alice-container user.containarium.stopped_at\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "/usr/bin/incus\n") || strings.Contains(got, "/usr/bin/incus,") {
		t.Errorf("a bare incus entry (every subcommand) is still present: %q", got)
	}
	if c := tenantSudoersContent("alice-container-bob"); !strings.Contains(c, "exec alice-container *") || strings.Contains(c, "bob-container") {
		t.Errorf("a collaborator must reach the owner's container only: %q", c)
	}
}

func TestInstallTenantSudoers(t *testing.T) {
	dir := useTempSudoers(t, func(string) error { return nil })
	if err := installTenantSudoers("alice", true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "containarium-alice"))
	if err != nil || string(b) != tenantSudoersContent("alice") {
		t.Fatalf("installed content = %q, err %v", b, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a temp file was left behind: %v", entries)
	}
	if err := installTenantSudoers("a b", true); err == nil {
		t.Error("an invalid username must be refused")
	}
}

func TestInstallTenantSudoers_ExistingAccountKeepsItsEntry(t *testing.T) {
	dir := useTempSudoers(t, func(string) error { return nil })
	old := "alice ALL=(root) NOPASSWD: /usr/bin/incus\n"
	if err := os.WriteFile(filepath.Join(dir, "containarium-alice"), []byte(old), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := installTenantSudoers("alice", false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "containarium-alice")); string(b) != old {
		t.Errorf("an existing account's entry was rewritten: %q", b)
	}
	if err := installTenantSudoers("alice", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "containarium-alice")); string(b) != tenantSudoersContent("alice") {
		t.Errorf("replace=true did not replace: %q", b)
	}
}

func TestInstallTenantSudoers_RejectedByVisudoKeepsOldFile(t *testing.T) {
	dir := useTempSudoers(t, func(string) error { return errors.New("syntax error") })
	old := "alice ALL=(root) NOPASSWD: /usr/bin/incus\n"
	final := filepath.Join(dir, "containarium-alice")
	if err := os.WriteFile(final, []byte(old), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := installTenantSudoers("alice", true); err == nil {
		t.Fatal("a rejected entry must be an error")
	}
	if b, _ := os.ReadFile(final); string(b) != old {
		t.Errorf("the existing file changed after a failed check: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the rejected temp file was not removed: %v", entries)
	}
	if err := installTenantSudoers("bob", true); err == nil {
		t.Error("a new account must not be created with an unchecked entry")
	}
	if _, err := os.Stat(filepath.Join(dir, "containarium-bob")); err == nil {
		t.Error("an entry was installed for bob despite the failed check")
	}
}

// With a real visudo available, the generated line must parse.
func TestTenantSudoersContent_ParsesWithRealVisudo(t *testing.T) {
	if _, err := exec.LookPath("visudo"); err != nil {
		t.Skip("visudo not installed")
	}
	p := filepath.Join(t.TempDir(), "containarium-alice")
	if err := os.WriteFile(p, []byte(tenantSudoersContent("alice")), 0o440); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("visudo", "-cf", p).CombinedOutput(); err != nil {
		t.Fatalf("visudo rejected the entry: %v: %s", err, out)
	}
}

// A new account's sudoers step (newAccountSteps) writes the scoped entry, not
// a bare sudo grant on incus.
func TestNewAccountSudoersStep_WritesScopedEntry(t *testing.T) {
	dir := useTempSudoers(t, func(string) error { return nil })
	if err := newAccountSteps.sudoers("alice"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "containarium-alice"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != tenantSudoersContent("alice") {
		t.Errorf("entry = %q, want the scoped content %q", b, tenantSudoersContent("alice"))
	}
	if strings.Contains(string(b), "/usr/bin/incus\n") {
		t.Errorf("entry still grants the bare incus binary: %q", b)
	}
}
