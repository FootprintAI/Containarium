package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A login like "x-container-y" can name both a collaborator of x and an owner
// from before the naming rule. Its record must never move from one box to the
// other, because the account already holds the first party's keys.
func TestGrantBoxAccessNeverRepointsAnAccount(t *testing.T) {
	const login = "x-container-y"
	const owners, others = login + "-container", "x-container"
	for name, wrapper := range map[string]string{
		"old wrapper": "sudo incus exec x",
		"new wrapper": "sudo /usr/local/bin/containariumd box-exec shell",
	} {
		t.Run(name, func(t *testing.T) {
			records, _ := redirectBoxAccess(t, wrapper)
			record := func() string {
				b, _ := os.ReadFile(filepath.Join(records, login)) // #nosec G304 -- test temp dir
				return strings.TrimSpace(string(b))
			}

			// Collaborator account first, then the legacy owner's box starts.
			ownBox := false
			tenantBoxExists = func(string) (bool, error) { return ownBox, nil }
			if err := grantNewBoxAccess(login, others); err != nil {
				t.Fatal(err)
			}
			ownBox = true
			if err := grantBoxAccess(login, owners); err == nil {
				t.Error("the collaborator's account was given to the legacy owner")
			}
			if got := record(); got != others {
				t.Errorf("record = %q, want %q", got, others)
			}

			// Legacy owner's box exists: no new account for another box.
			if err := revokeBoxAccess(login); err != nil {
				t.Fatal(err)
			}
			if err := grantNewBoxAccess(login, others); err == nil {
				t.Error("a new account was made for another box than the login's own")
			}
			// Nor may an existing, not yet recorded, account be pointed there.
			if err := grantBoxAccess(login, others); err == nil {
				t.Error("an existing account was pointed at another box")
			}
			if got := record(); got != "" {
				t.Errorf("record = %q, want none", got)
			}
		})
	}
}
