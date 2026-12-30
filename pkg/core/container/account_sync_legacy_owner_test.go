//go:build !windows

package container

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func keepAll(_ context.Context, keys []string) ([]string, int, error) { return keys, 0, nil }

// S12: the startup recovery of a missing owner account whose name contains
// "-container-" (box "x-container-y-container", login "x-container-y") would
// be refused at the sudoers step and rolled back on every daemon start. The
// sync now refuses it before any account is created, and says why.
func TestSyncOwnerAccounts_LegacyOwnerIsNotCreated(t *testing.T) {
	var created []string
	prevC, prevE := createJumpServerAccountFn, jumpUserExists
	createJumpServerAccountFn = func(u, _, _ string, _ bool) error { created = append(created, u); return nil }
	jumpUserExists = func(string) bool { return false }
	t.Cleanup(func() { createJumpServerAccountFn, jumpUserExists = prevC, prevE })

	m := NewWithBackend(&syncBackend{name: "x-container-y-container", file: syncActiveKey + "\n"})
	for _, dry := range []bool{false, true} {
		res, err := m.SyncOwnerAccounts(OwnerSyncOptions{KeyFilter: keepAll, DryRun: dry})
		if err != nil {
			t.Fatal(err)
		}
		if len(created) != 0 {
			t.Fatalf("dry=%v: an account was created for a legacy owner: %q", dry, created)
		}
		if strings.Join(res.Failed, ",") != "x-container-y" || len(res.Restored) != 0 {
			t.Fatalf("dry=%v: res = %+v, want x-container-y in Failed", dry, res)
		}
		if why := res.FailReasons["x-container-y"]; !strings.Contains(why, "containariumd audit names") {
			t.Errorf("dry=%v: reason %q does not point to `containariumd audit names`", dry, why)
		}
	}
}

// An existing account of such an owner is not this path's business: with
// Force it goes to CreateJumpServerAccount's existing-account branch, which
// writes no sudoers entry, as before.
func TestSyncOwnerAccounts_LegacyOwnerWithAccountIsNotRefused(t *testing.T) {
	var created []string
	prevC, prevA, prevE := createJumpServerAccountFn, addAuthorizedKeyFn, jumpUserExists
	createJumpServerAccountFn = func(u, _, _ string, _ bool) error { created = append(created, u); return nil }
	addAuthorizedKeyFn = func(string, string) error { return nil }
	jumpUserExists = func(string) bool { return true }
	t.Cleanup(func() { createJumpServerAccountFn, addAuthorizedKeyFn, jumpUserExists = prevC, prevA, prevE })

	m := NewWithBackend(&syncBackend{name: "x-container-y-container", file: syncActiveKey + "\n"})
	res, err := m.SyncOwnerAccounts(OwnerSyncOptions{KeyFilter: keepAll, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(created, ",") != "x-container-y" || len(res.Failed) != 0 {
		t.Fatalf("created %q, res %+v", created, res)
	}
}

// The cause of any other failed create is kept, so the daemon can log it.
func TestSyncOwnerAccounts_KeepsCreateError(t *testing.T) {
	prevC, prevE := createJumpServerAccountFn, jumpUserExists
	createJumpServerAccountFn = func(string, string, string, bool) error { return errors.New("useradd failed: exit 16") }
	jumpUserExists = func(string) bool { return false }
	t.Cleanup(func() { createJumpServerAccountFn, jumpUserExists = prevC, prevE })

	res, err := syncManager().SyncOwnerAccounts(OwnerSyncOptions{KeyFilter: keepAll})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Failed, ",") != "zzsyncrevoked" || res.FailReasons["zzsyncrevoked"] != "useradd failed: exit 16" {
		t.Fatalf("res = %+v", res)
	}
}
