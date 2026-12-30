package container

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stubTenantGroup(t *testing.T, join func(string) (bool, error), remove func(string) error) {
	t.Helper()
	prevJoin, prevRemove := joinTenantGroupFn, removeNewJumpAccountFn
	joinTenantGroupFn, removeNewJumpAccountFn = join, remove
	t.Cleanup(func() { joinTenantGroupFn, removeNewJumpAccountFn = prevJoin, prevRemove })
}

// The group join takes the same passwd/group locks as useradd, so within the
// daemon it waits for useraddMu like useradd does.
func TestJoinTenantGroup_SerializedWithUseradd(t *testing.T) {
	joined := make(chan struct{})
	stubTenantGroup(t, func(string) (bool, error) { close(joined); return false, nil }, func(string) error { return nil })
	useraddMu.Lock()
	done := make(chan error, 1)
	go func() { done <- joinTenantGroup("alice") }()
	select {
	case <-joined:
		useraddMu.Unlock()
		t.Fatal("joined while useraddMu was held")
	case <-time.After(100 * time.Millisecond):
	}
	useraddMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A new account that cannot join an active block is removed again, so no
// tenant account exists outside the block; an existing account is left as it
// is (it may be serving a box) and the error is returned.
func TestJoinTenantGroupOrRollBack(t *testing.T) {
	joinErr := errors.New("usermod: cannot lock /etc/group")
	for _, tt := range []struct {
		name        string
		active      bool
		err         error
		created     bool
		removeErr   error
		wantErr     bool
		wantRemoved bool
		wantInErr   string
	}{
		{name: "joined", created: true},
		{name: "new account, block active, join fails", active: true, err: joinErr, created: true, wantErr: true, wantRemoved: true},
		{name: "existing account, block active, join fails", active: true, err: joinErr, wantErr: true},
		{name: "block not applied, join fails", err: joinErr, created: true},
		// A rollback that fails is said loudly: the account may still log in
		// outside the block.
		{name: "rollback fails", active: true, err: joinErr, created: true, removeErr: errors.New("userdel: cannot lock /etc/passwd"),
			wantErr: true, wantRemoved: true, wantInErr: "may still exist and log in"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			removed := false
			stubTenantGroup(t,
				func(string) (bool, error) { return tt.active, tt.err },
				func(string) error { removed = true; return tt.removeErr })
			err := joinTenantGroupOrRollBack("alice", tt.created)
			if (err != nil) != tt.wantErr || removed != tt.wantRemoved {
				t.Fatalf("err = %v removed = %v, want err %v removed %v", err, removed, tt.wantErr, tt.wantRemoved)
			}
			if tt.wantInErr != "" && (!strings.Contains(err.Error(), tt.wantInErr) || !strings.Contains(err.Error(), "cannot lock /etc/passwd")) {
				t.Errorf("err = %v, want it to say %q and carry the rollback error", err, tt.wantInErr)
			}
		})
	}
}

func stubRemoval(t *testing.T, run func(name string, args ...string) error) string {
	t.Helper()
	dir := t.TempDir()
	prevRun, prevDir := accountLockRunFn, sudoersDir
	accountLockRunFn, sudoersDir = run, dir
	t.Cleanup(func() { accountLockRunFn, sudoersDir = prevRun, prevDir })
	return dir
}

// The rollback deletes through the account lock (flock + retry, in
// hostharden) and inside useraddMu, and reports both failures.
func TestRemoveNewJumpAccount(t *testing.T) {
	t.Run("removes account and sudoers entry", func(t *testing.T) {
		var got []string
		dir := stubRemoval(t, func(name string, args ...string) error {
			got = append(got, name+" "+strings.Join(args, " "))
			return nil
		})
		sudoers := filepath.Join(dir, "containarium-alice")
		if err := os.WriteFile(sudoers, []byte("x"), 0o440); err != nil {
			t.Fatal(err)
		}
		if err := removeNewJumpAccount("alice"); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != "userdel -r alice" {
			t.Fatalf("calls = %q, want one locked userdel -r alice", got)
		}
		if _, err := os.Stat(sudoers); !os.IsNotExist(err) {
			t.Errorf("sudoers entry left: %v", err)
		}
	})
	t.Run("userdel failure is returned", func(t *testing.T) {
		stubRemoval(t, func(string, ...string) error { return errors.New("userdel: cannot lock /etc/passwd") })
		if err := removeNewJumpAccount("alice"); err == nil || !strings.Contains(err.Error(), "cannot lock") {
			t.Fatalf("err = %v, want the userdel failure", err)
		}
	})
	t.Run("no sudoers entry is not an error", func(t *testing.T) {
		stubRemoval(t, func(string, ...string) error { return nil })
		if err := removeNewJumpAccount("alice"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("waits for useraddMu", func(t *testing.T) {
		ran := make(chan struct{})
		stubRemoval(t, func(string, ...string) error { close(ran); return nil })
		useraddMu.Lock()
		done := make(chan error, 1)
		go func() { done <- removeNewJumpAccount("alice") }()
		select {
		case <-ran:
			useraddMu.Unlock()
			t.Fatal("userdel ran while useraddMu was held")
		case <-time.After(100 * time.Millisecond):
		}
		useraddMu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// S13: a new account whose state step fails is rolled back, not left
// unlocked and outside the group; an existing one is left as it is.
func TestCompleteJumpAccount(t *testing.T) {
	stateErr := errors.New("failed to write sudoers")
	for _, tt := range []struct {
		name        string
		stateErr    error
		created     bool
		wantErr     bool
		wantRemoved bool
		wantJoined  bool
	}{
		{name: "new account, state ok", created: true, wantJoined: true},
		{name: "new account, state fails", stateErr: stateErr, created: true, wantErr: true, wantRemoved: true},
		{name: "existing account, state fails", stateErr: stateErr, wantErr: true},
		{name: "existing account, state ok", wantJoined: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			removed, joined := false, false
			stubTenantGroup(t,
				func(string) (bool, error) { joined = true; return false, nil },
				func(string) error { removed = true; return nil })
			prev := ensureJumpAccountStateFn
			ensureJumpAccountStateFn = func(string, bool) error { return tt.stateErr }
			t.Cleanup(func() { ensureJumpAccountStateFn = prev })
			err := completeJumpAccount("alice", tt.created)
			if (err != nil) != tt.wantErr || removed != tt.wantRemoved || joined != tt.wantJoined {
				t.Fatalf("err = %v removed = %v joined = %v, want err %v removed %v joined %v",
					err, removed, joined, tt.wantErr, tt.wantRemoved, tt.wantJoined)
			}
		})
	}
}

// S16: every failed step after CreateJumpServerAccount's own useradd rolls
// back through the shared, locked, loud rollback; none is a bare userdel.
func TestFinishNewJumpAccount_RollsBackEveryFailedStep(t *testing.T) {
	boom := errors.New("boom")
	for _, failAt := range []string{"unlock", "sshkey", "sudoers", "join"} {
		t.Run(failAt, func(t *testing.T) {
			removals := 0
			var ran []string
			stubTenantGroup(t,
				func(string) (bool, error) {
					ran = append(ran, "join")
					if failAt == "join" {
						return true, boom
					}
					return false, nil
				},
				func(string) error { removals++; return errors.New("userdel: cannot lock /etc/passwd") })
			prev := newAccountSteps
			newAccountSteps = jumpAccountSteps{
				unlock: func(string) error { ran = append(ran, "unlock"); return errIf(failAt == "unlock", boom) },
				sshKey: func(string, string, bool) error { ran = append(ran, "sshkey"); return errIf(failAt == "sshkey", boom) },
				access: func(_, _ string) error { ran = append(ran, "sudoers"); return errIf(failAt == "sudoers", boom) },
			}
			t.Cleanup(func() { newAccountSteps = prev })
			err := finishNewJumpAccount("alice", "alice-container", testSSHKey, false)
			if !errors.Is(err, boom) || removals != 1 {
				t.Fatalf("err = %v removals = %d, want the step's error and exactly one rollback", err, removals)
			}
			if ran[len(ran)-1] != failAt {
				t.Errorf("steps run = %v: a step ran after %q failed", ran, failAt)
			}
			if !strings.Contains(err.Error(), "rollback FAILED") {
				t.Errorf("a failed rollback is not in the error: %v", err)
			}
		})
	}
	t.Run("all steps ok", func(t *testing.T) {
		stubTenantGroup(t, func(string) (bool, error) { return false, nil }, func(string) error { t.Fatal("removed"); return nil })
		prev := newAccountSteps
		newAccountSteps = jumpAccountSteps{
			unlock: func(string) error { return nil },
			sshKey: func(string, string, bool) error { return nil },
			access: func(_, _ string) error { return nil },
		}
		t.Cleanup(func() { newAccountSteps = prev })
		if err := finishNewJumpAccount("alice", "alice-container", testSSHKey, false); err != nil {
			t.Fatal(err)
		}
	})
}

func errIf(cond bool, err error) error {
	if cond {
		return err
	}
	return nil
}
