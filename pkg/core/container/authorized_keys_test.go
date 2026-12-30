package container

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// withTestHomeRoot overrides the package's home root + user-exists check
// for a single test. Restores the originals via t.Cleanup so tests run
// in any order without bleeding state.
func withTestHomeRoot(t *testing.T, homeRoot string, userExistsFn func(string) bool) {
	t.Helper()
	origHome := authorizedKeysHomeRoot
	origExists := authorizedKeysUserExists
	authorizedKeysHomeRoot = homeRoot
	authorizedKeysUserExists = userExistsFn
	origChown := authorizedKeysChown
	authorizedKeysChown = func(*os.File, int, int) error { return nil }
	origOwner := userSSHOwner
	userSSHOwner = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	t.Cleanup(func() {
		userSSHOwner = origOwner
		authorizedKeysChown = origChown
		authorizedKeysHomeRoot = origHome
		authorizedKeysUserExists = origExists
	})
}

const validTestKey1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBZkMdKTk8EXlTr5tlsIfAvlCi2iCl0YB/YDua3uMyDX test1"
const validTestKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtmr5hyCwDmlxelT+dTGxmh8SpOObOWJIhoRa61oY2Q test2"

// TestJumpServerAuthorizesAllRequestKeys_470 is the #470 regression.
//
// The manager seeds the HOST jump-server authorized_keys with SSHKeys[0]
// only (CreateJumpServerAccount → setupUserSSHKey OVERWRITES the host file
// with a single key), then must AddAuthorizedKey the rest. Without that
// loop, any key after the first lands only in the CONTAINER-internal
// authorized_keys, never the host file the sentinel syncs from — so a
// client using e.g. an automation key that sorts after a registered key is
// rejected at the sentinel (publickey) though the box itself would accept it.
//
// This test exercises the host-side invariant the fix relies on: after the
// seed-then-authorize-the-rest sequence, EVERY supplied key is present in
// the host authorized_keys.
func TestJumpServerAuthorizesAllRequestKeys_470(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	const user = "boxuser"
	keys := []string{validTestKey1, validTestKey2}

	// Simulate CreateJumpServerAccount seeding the host file with keys[0]
	// (setupUserSSHKey writes exactly one key, overwriting).
	akPath := filepath.Join(tmp, user, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(akPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(akPath, []byte(keys[0]+"\n"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// The fix: authorize the remaining keys host-side.
	for _, k := range keys[1:] {
		if err := AddAuthorizedKey(user, k); err != nil {
			t.Fatalf("AddAuthorizedKey(%q): %v", k, err)
		}
	}

	content, err := os.ReadFile(akPath)
	if err != nil {
		t.Fatalf("readback: %v", err)
	}
	for i, k := range keys {
		if !strings.Contains(string(content), k) {
			t.Errorf("host authorized_keys missing key[%d] — the sentinel would reject a client using it; #470 regression:\nkey:  %s\nfile:\n%s", i, k, content)
		}
	}
}

func TestAddAuthorizedKey_CreatesDirAndFile(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("alice", validTestKey1); err != nil {
		t.Fatalf("AddAuthorizedKey: %v", err)
	}

	akPath := filepath.Join(tmp, "alice", ".ssh", "authorized_keys")
	content, err := os.ReadFile(akPath)
	if err != nil {
		t.Fatalf("readback: %v", err)
	}
	if !strings.Contains(string(content), validTestKey1) {
		t.Errorf("file missing the key:\n%s", content)
	}
	if !strings.HasSuffix(string(content), "\n") {
		t.Errorf("file doesn't end in newline (sshd may reject)")
	}

	if runtime.GOOS != "windows" {
		st, _ := os.Stat(akPath)
		if mode := st.Mode().Perm(); mode != 0o600 {
			t.Errorf("authorized_keys mode = %o, want 0600", mode)
		}
		stDir, _ := os.Stat(filepath.Dir(akPath))
		if mode := stDir.Mode().Perm(); mode != 0o700 {
			t.Errorf(".ssh dir mode = %o, want 0700", mode)
		}
	}
}

func TestAddAuthorizedKey_AppendsToExisting(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("bob", validTestKey1); err != nil {
		t.Fatalf("add 1: %v", err)
	}
	if err := AddAuthorizedKey("bob", validTestKey2); err != nil {
		t.Fatalf("add 2: %v", err)
	}

	content, _ := os.ReadFile(filepath.Join(tmp, "bob", ".ssh", "authorized_keys"))
	if !strings.Contains(string(content), validTestKey1) {
		t.Errorf("first key missing after second add")
	}
	if !strings.Contains(string(content), validTestKey2) {
		t.Errorf("second key missing")
	}
	// Two lines + trailing newline.
	nonEmpty := 0
	for _, line := range strings.Split(string(content), "\n") {
		if strings.TrimSpace(line) != "" {
			nonEmpty++
		}
	}
	if nonEmpty != 2 {
		t.Errorf("expected 2 lines after two adds, got %d:\n%s", nonEmpty, content)
	}
}

func TestAddAuthorizedKey_Idempotent(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("carol", validTestKey1); err != nil {
		t.Fatalf("first: %v", err)
	}
	// Same key again — no error, no duplicate.
	if err := AddAuthorizedKey("carol", validTestKey1); err != nil {
		t.Fatalf("second (idempotent): %v", err)
	}

	content, _ := os.ReadFile(filepath.Join(tmp, "carol", ".ssh", "authorized_keys"))
	count := strings.Count(string(content), validTestKey1)
	if count != 1 {
		t.Errorf("expected key once after double-add, got %d times", count)
	}
}

func TestAddAuthorizedKey_RejectsBadKey(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("dave", "not a real ssh key"); err == nil {
		t.Errorf("expected error for invalid key, got nil")
	}
}

func TestAddAuthorizedKey_RejectsUnknownUser(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return false }) // user doesn't exist

	err := AddAuthorizedKey("eve", validTestKey1)
	if err == nil {
		t.Fatal("expected error for nonexistent user, got nil")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("error %q should mention nonexistence", err)
	}
}

func TestRemoveAuthorizedKey_StripsAndPreservesOthers(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("frank", validTestKey1); err != nil {
		t.Fatalf("add 1: %v", err)
	}
	if err := AddAuthorizedKey("frank", validTestKey2); err != nil {
		t.Fatalf("add 2: %v", err)
	}

	if err := RemoveAuthorizedKey("frank", validTestKey1); err != nil {
		t.Fatalf("remove: %v", err)
	}

	content, _ := os.ReadFile(filepath.Join(tmp, "frank", ".ssh", "authorized_keys"))
	if strings.Contains(string(content), validTestKey1) {
		t.Errorf("removed key still present:\n%s", content)
	}
	if !strings.Contains(string(content), validTestKey2) {
		t.Errorf("other key got removed too:\n%s", content)
	}
}

func TestRemoveAuthorizedKey_NoOpWhenAbsent(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	if err := AddAuthorizedKey("greta", validTestKey1); err != nil {
		t.Fatalf("setup: %v", err)
	}
	// Remove a key that was never added — should succeed silently.
	if err := RemoveAuthorizedKey("greta", validTestKey2); err != nil {
		t.Errorf("removing non-present key should not error, got: %v", err)
	}
	// And the existing key must remain.
	content, _ := os.ReadFile(filepath.Join(tmp, "greta", ".ssh", "authorized_keys"))
	if !strings.Contains(string(content), validTestKey1) {
		t.Errorf("existing key disappeared after no-op remove")
	}
}

func TestCountAuthorizedKeys(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })

	// No file yet.
	if n, err := CountAuthorizedKeys("henry"); err != nil || n != 0 {
		t.Errorf("expected 0/nil for missing file, got %d / %v", n, err)
	}

	_ = AddAuthorizedKey("henry", validTestKey1)
	if n, _ := CountAuthorizedKeys("henry"); n != 1 {
		t.Errorf("expected 1 after add, got %d", n)
	}

	_ = AddAuthorizedKey("henry", validTestKey2)
	if n, _ := CountAuthorizedKeys("henry"); n != 2 {
		t.Errorf("expected 2 after second add, got %d", n)
	}

	_ = RemoveAuthorizedKey("henry", validTestKey1)
	if n, _ := CountAuthorizedKeys("henry"); n != 1 {
		t.Errorf("expected 1 after remove, got %d", n)
	}
}

// AddAuthorizedKey never writes a line longer than MaxAuthorizedKeyBytes, the
// cap the replace path already applies. A longer line is one the host's key
// scan skips, which leaves the account "not fully read" and makes every other
// account's key removal on the host fail closed (#4550).
func TestAddAuthorizedKey_CapsLineLength(t *testing.T) {
	pad := func(n int) string {
		key := validTestKey1 + " "
		return key + strings.Repeat("c", n-len(key))
	}
	tests := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{"exactly the cap is written", pad(MaxAuthorizedKeyBytes), false},
		{"one byte over the cap is refused", pad(MaxAuthorizedKeyBytes + 1), true},
		{"far over the cap is refused", pad(128 * 1024), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			withTestHomeRoot(t, tmp, func(string) bool { return true })
			err := AddAuthorizedKey("alice", tt.key)
			if (err != nil) != tt.wantErr {
				t.Fatalf("AddAuthorizedKey err = %v, wantErr %v", err, tt.wantErr)
			}
			content, _ := os.ReadFile(filepath.Join(tmp, "alice", ".ssh", "authorized_keys"))
			if got := strings.Contains(string(content), tt.key); got == tt.wantErr {
				t.Errorf("key written = %v, want %v", got, !tt.wantErr)
			}
		})
	}
}

// padKey returns validTestKey1 with a comment padded to exactly n bytes.
func padKey(n int) string {
	key := validTestKey1 + " "
	return key + strings.Repeat("c", n-len(key))
}

// Re-adding a key that is already a line is a no-op, whatever its length:
// the cap applies to what would be written, and nothing is.
func TestAddAuthorizedKey_ReAddingStoredOverCapKeyIsNoOp(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })
	big := padKey(MaxAuthorizedKeyBytes + 100)
	dir := filepath.Join(tmp, "alice", ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(big+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AddAuthorizedKey("alice", big); err != nil {
		t.Fatalf("re-adding a stored key: %v, want no-op", err)
	}
}

// The jump-account seed writers (create and collaborator paths) apply the
// same cap as AddAuthorizedKey, so no platform path writes a line the host
// key scan skips (#4550).
func TestSeedWriters_CapLineLength(t *testing.T) {
	writers := map[string]func(user, key string) error{
		"setupUserSSHKey":  func(u, k string) error { return setupUserSSHKey(u, k, false) },
		"updateUserSSHKey": func(u, k string) error { return updateUserSSHKey(u, k, false) },
	}
	tests := []struct {
		name    string
		n       int
		wantErr bool
	}{
		{"exactly the cap is written", MaxAuthorizedKeyBytes, false},
		{"one byte over the cap is refused", MaxAuthorizedKeyBytes + 1, true},
		{"far over the cap is refused", 128 * 1024, true},
	}
	for wname, write := range writers {
		for _, tt := range tests {
			t.Run(wname+"/"+tt.name, func(t *testing.T) {
				tmp := t.TempDir()
				withTestHomeRoot(t, tmp, func(string) bool { return true })
				if err := os.MkdirAll(filepath.Join(tmp, "alice"), 0o755); err != nil {
					t.Fatal(err)
				}
				key := padKey(tt.n)
				err := write("alice", key)
				if (err != nil) != tt.wantErr {
					t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
				}
				content, _ := os.ReadFile(filepath.Join(tmp, "alice", ".ssh", "authorized_keys"))
				if got := strings.Contains(string(content), key); got == tt.wantErr {
					t.Errorf("key written = %v, want %v", got, !tt.wantErr)
				}
			})
		}
	}
}

// ValidateHostSSHPublicKey (used by the strict replace-path validator) adds
// the cap to the usual checks.
func TestValidateHostSSHPublicKey_Cap(t *testing.T) {
	if err := ValidateHostSSHPublicKey(padKey(MaxAuthorizedKeyBytes)); err != nil {
		t.Fatalf("exactly the cap: %v", err)
	}
	err := ValidateHostSSHPublicKey(padKey(MaxAuthorizedKeyBytes + 1))
	if err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("over the cap: %v, want a byte-limit error", err)
	}
	if err := ValidateHostSSHPublicKey("your_key_here"); err == nil {
		t.Fatal("placeholder accepted; the usual validation must still run")
	}
}

// AddCollaborator refuses an over-cap key in its input checks, before any
// user, jump account or record is made (a nil manager would panic past them).
func TestAddCollaborator_RefusesOverCapKeyFirst(t *testing.T) {
	var cm *CollaboratorManager
	_, err := cm.AddCollaborator("alice", "bob", []string{validTestKey1, padKey(MaxAuthorizedKeyBytes + 1)}, false, false)
	if err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("err = %v, want a byte-limit error", err)
	}
}

// A stored collaborator value holds every key joined by newlines. The cap is
// per line: a set whose total is over MaxAuthorizedKeyBytes but whose lines
// are each under it is written, and one over-cap line inside it is refused.
func TestSeedWriters_CapIsPerLine(t *testing.T) {
	under := MaxAuthorizedKeyBytes - 100
	many := strings.Join([]string{padKey(under), validTestKey2 + " " + strings.Repeat("d", under-len(validTestKey2)-1)}, "\n")
	oneOver := strings.Join([]string{validTestKey2, padKey(MaxAuthorizedKeyBytes + 1)}, "\n")
	writers := map[string]func(user, key string) error{
		"setupUserSSHKey":  func(u, k string) error { return setupUserSSHKey(u, k, false) },
		"updateUserSSHKey": func(u, k string) error { return updateUserSSHKey(u, k, false) },
	}
	for wname, write := range writers {
		t.Run(wname, func(t *testing.T) {
			tmp := t.TempDir()
			withTestHomeRoot(t, tmp, func(string) bool { return true })
			if err := os.MkdirAll(filepath.Join(tmp, "alice"), 0o755); err != nil {
				t.Fatal(err)
			}
			if len(many) <= MaxAuthorizedKeyBytes {
				t.Fatalf("test set is %d bytes, want over the cap", len(many))
			}
			if err := write("alice", many); err != nil {
				t.Fatalf("multi-key set with every line under the cap: %v", err)
			}
			if err := write("alice", oneOver); err == nil || !strings.Contains(err.Error(), "byte limit") {
				t.Fatalf("set with one over-cap line: %v, want a byte-limit error", err)
			}
			// The cap measures what is written: interior lines are written
			// untrimmed, so padding around a key and a whitespace-only line
			// count too.
			for name, v := range map[string]string{
				"interior line padded with spaces": validTestKey1 + strings.Repeat(" ", 70000) + "\n" + validTestKey2,
				"whitespace-only interior line":    validTestKey1 + "\n" + strings.Repeat(" ", MaxAuthorizedKeyBytes+1) + "\n" + validTestKey2,
			} {
				if err := write("alice", v); err == nil || !strings.Contains(err.Error(), "byte limit") {
					t.Fatalf("%s: %v, want a byte-limit error", name, err)
				}
			}
		})
	}
}

// stubJumpHostSteps replaces the host-account steps of CreateJumpServerAccount
// for one test: exists answers userExists, and useradd / self-heal record
// whether they ran instead of touching the host.
func stubJumpHostSteps(t *testing.T, exists bool) (useradd, healed *bool) {
	t.Helper()
	prevExists, prevAdd, prevHeal := jumpUserExists, jumpUseradd, jumpSelfHeal
	t.Cleanup(func() { jumpUserExists, jumpUseradd, jumpSelfHeal = prevExists, prevAdd, prevHeal })
	// The tenant-group join (#4554) runs after the key step on both paths;
	// keep it off the host as well.
	prevJoin := joinTenantGroupFn
	t.Cleanup(func() { joinTenantGroupFn = prevJoin })
	joinTenantGroupFn = func(string) (bool, error) { return false, nil }
	var added, heal bool
	jumpUserExists = func(string) bool { return exists }
	jumpUseradd = func(string, bool) error { added = true; return errors.New("stub: no useradd in tests") }
	jumpSelfHeal = func(string, bool) error { heal = true; return nil }
	return &added, &heal
}

// A new account: an over-cap line is refused before useradd runs, whether or
// not the suite runs as root; a stored multi-key value whose lines are each
// under the cap gets as far as useradd.
func TestCreateJumpServerAccount_CapIsPerLineAndBeforeUseradd(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		wantCapErr  bool
		wantUseradd bool
	}{
		{"one over-cap key", padKey(MaxAuthorizedKeyBytes + 1), true, false},
		{"over-cap line inside a multi-key value", validTestKey2 + "\n" + padKey(MaxAuthorizedKeyBytes+1), true, false},
		{"multi-key value over the cap in total, each line under it",
			padKey(MaxAuthorizedKeyBytes-10) + "\n" + padKey(MaxAuthorizedKeyBytes-10) + "\n", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useradd, _ := stubJumpHostSteps(t, false)
			err := CreateJumpServerAccount("alice", "alice-container", tt.value, false)
			if got := err != nil && strings.Contains(err.Error(), "byte limit"); got != tt.wantCapErr {
				t.Fatalf("err = %v, want byte-limit error %v", err, tt.wantCapErr)
			}
			if *useradd != tt.wantUseradd {
				t.Fatalf("useradd ran = %v, want %v", *useradd, tt.wantUseradd)
			}
		})
	}
}

// An existing account (sync-accounts / recover --force): the self-heal runs
// and a stored value already in the file is a no-op, whatever its length; a
// multi-key value under the cap line by line is written.
func TestCreateJumpServerAccount_ExistingAccountSelfHealsAndKeepsNoOp(t *testing.T) {
	tmp := t.TempDir()
	withTestHomeRoot(t, tmp, func(string) bool { return true })
	stored := padKey(MaxAuthorizedKeyBytes + 100)
	dir := filepath.Join(tmp, "alice", ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(stored+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	useradd, healed := stubJumpHostSteps(t, true)
	if err := CreateJumpServerAccount("alice", "alice-container", stored, false); err != nil {
		t.Fatalf("re-seeding a stored over-cap key: %v, want no-op", err)
	}
	if !*healed || *useradd {
		t.Fatalf("self-heal ran = %v, useradd ran = %v; want true, false", *healed, *useradd)
	}

	many := padKey(MaxAuthorizedKeyBytes-10) + "\n" + validTestKey2 + " " + strings.Repeat("d", MaxAuthorizedKeyBytes-200)
	if err := CreateJumpServerAccount("alice", "alice-container", many, false); err != nil {
		t.Fatalf("multi-key value with each line under the cap: %v", err)
	}
}
