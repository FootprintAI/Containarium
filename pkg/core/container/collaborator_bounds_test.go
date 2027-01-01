package container

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
)

// hangingBackend is accountBackend with one call that does not return until
// release is closed: the command named hang, every file push when hang is
// "WriteFile", or the push of one file when hang is its path. A hung adduser has created the account before it hangs.
type hangingBackend struct {
	*accountBackend
	hang    string
	release chan struct{}
	once    sync.Once
}

func newHangingBackend(t *testing.T, hang string) *hangingBackend {
	f := &hangingBackend{accountBackend: newAccountBackend(), hang: hang, release: make(chan struct{})}
	t.Cleanup(f.resume)
	return f
}

// resume lets the hung call, and every later one, return.
func (f *hangingBackend) resume() { f.once.Do(func() { close(f.release) }) }

func (f *hangingBackend) Exec(c string, command []string) error {
	err := f.accountBackend.Exec(c, command)
	if boxStep(command)[0] == f.hang {
		<-f.release
	}
	return err
}

func (f *hangingBackend) WriteFile(c, path string, content []byte, mode string) error {
	if f.hang == "WriteFile" || f.hang == path {
		<-f.release
	}
	return f.accountBackend.WriteFile(c, path, content, mode)
}

func (f *hangingBackend) hasAccount(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accounts[name]
}

func shrinkCollaboratorBounds(t *testing.T, steps, rollback, remove time.Duration) {
	t.Helper()
	ps, pr, pm := addStepsTimeout, addRollbackTimeout, removeStepsTimeout
	addStepsTimeout, addRollbackTimeout, removeStepsTimeout = steps, rollback, remove
	t.Cleanup(func() { addStepsTimeout, addRollbackTimeout, removeStepsTimeout = ps, pr, pm })
}

// The bounds the maintainer set for #4264.
func TestCollaboratorBounds_Production(t *testing.T) {
	if got := addStepsTimeout + addRollbackTimeout; got != 2*time.Minute {
		t.Errorf("an add's in-box commands, rollback included, are bounded by %s, want 2m", got)
	}
	if removeSlotWait != 5*time.Second {
		t.Errorf("a remove waits %s for a slot, want 5s", removeSlotWait)
	}
	if collaborator.MaxLockConnsPerBox != 2 {
		t.Errorf("slots per box = %d, want 2", collaborator.MaxLockConnsPerBox)
	}
}

// #4264: an add whose in-box command does not return fails within its bound,
// gives the account lock (and so its slot) back, and leaves nothing that blocks
// a retry.
func TestAddCollaborator_HungInBoxCommandFailsWithinBound(t *testing.T) {
	for _, hang := range []string{"claim", "adduser", "WriteFile", "mkdir", "chmod", "usermod", "/bin/sh"} {
		t.Run(hang, func(t *testing.T) {
			shrinkCollaboratorBounds(t, 100*time.Millisecond, 5*time.Second, 5*time.Second)
			stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
			fake := newHangingBackend(t, hang)
			rows := newRowTable()
			unlocked := 0
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
				lockAccount: func(context.Context, string, string) (func(), error) {
					return func() { unlocked++ }, nil
				}}

			done := make(chan error, 1)
			go func() {
				_, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, true)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want a deadline error", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the add did not return within its bound")
			}
			if unlocked != 1 {
				t.Errorf("account lock released %d times, want 1", unlocked)
			}
			if fake.hasAccount(rbAccount) {
				t.Error("the failed add left its account behind")
			}
			if _, err := rows.get(context.Background(), rbBox, "alice"); !errors.Is(err, collaborator.ErrNotFound) {
				t.Errorf("the failed add left a row: %v", err)
			}

			fake.resume()
			addStepsTimeout = 10 * time.Second
			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, true); err != nil {
				t.Fatalf("retry: %v", err)
			}
		})
	}
}

// The last in-box step, the logrotate push, is best effort: when it does not
// return, the add stops waiting for it within the bound and still succeeds.
func TestAddCollaborator_HungLogrotatePushDoesNotHoldTheLock(t *testing.T) {
	shrinkCollaboratorBounds(t, 500*time.Millisecond, 5*time.Second, 5*time.Second)
	stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
	fake := newHangingBackend(t, "/etc/logrotate.d/sudo-io")
	rows := newRowTable()
	unlocked := make(chan struct{})
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
		lockAccount: func(context.Context, string, string) (func(), error) {
			return func() { close(unlocked) }, nil
		}}

	done := make(chan error, 1)
	go func() {
		_, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false)
		done <- err
	}()
	select {
	case <-unlocked:
	case <-time.After(10 * time.Second):
		t.Fatal("the account lock was not released within the bound")
	}
	if err := <-done; err != nil {
		t.Fatalf("a hung best-effort push must not fail the add: %v", err)
	}
	if !fake.hasAccount(rbAccount) {
		t.Error("the account is missing after a successful add")
	}
	if _, err := rows.get(context.Background(), rbBox, "alice"); err != nil {
		t.Errorf("the row is missing after a successful add: %v", err)
	}
}

// A create that times out may have failed on an account that was there before.
// The cleanup must keep to the leftover rule: a live collaborator's account
// (it has a row) and a foreign account are not touched.
func TestCreateCollaboratorUser_TimedOutCreateSparesAccountsNotOurs(t *testing.T) {
	cases := []struct {
		name, gecos string
		rows        []string
		locked      bool
	}{
		{"live collaborator", "Collaborator " + rbAccount, []string{"alice"}, true},
		{"foreign account", "Someone Else", nil, true},
		{"no account lock", "Collaborator " + rbAccount, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shrinkCollaboratorBounds(t, 50*time.Millisecond, 5*time.Second, 5*time.Second)
			fake := newHangingBackend(t, "adduser")
			fake.accounts[rbAccount] = true
			fake.gecos[rbAccount] = tc.gecos
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rowsFor(tc.rows...)}

			err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, tc.locked)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want a deadline error", err)
			}
			if !fake.hasAccount(rbAccount) {
				t.Error("an account that is not provably ours was removed")
			}
		})
	}
}

// A remove holds a slot too, so its in-box commands are bounded as well. The
// host-side revocation still happens; the row stays, as the account in the box
// is not confirmed gone.
func TestRemoveCollaborator_HungInBoxCommandStillRevokes(t *testing.T) {
	shrinkCollaboratorBounds(t, 5*time.Second, 5*time.Second, 100*time.Millisecond)
	jumpDeleted, rowRemoved, unlocked := 0, 0, 0
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error { jumpDeleted++; return nil }
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
	fake := newHangingBackend(t, "userdel")
	cm := &CollaboratorManager{manager: &Manager{incus: fake},
		removeRow:   func(context.Context, string, string) error { rowRemoved++; return nil },
		markPending: func(context.Context, string, string) error { return nil },
		lockAccount: func(context.Context, string, string) (func(), error) { return func() { unlocked++ }, nil }}

	done := make(chan error, 1)
	go func() { done <- cm.RemoveCollaborator(rbOwner, "alice") }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("remove err = %v, want a deadline error", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the remove did not return within its bound")
	}
	if jumpDeleted != 1 || rowRemoved != 0 || unlocked != 1 {
		t.Errorf("jump account deletions, row removals, unlocks = %d, %d, %d; want 1, 0, 1", jumpDeleted, rowRemoved, unlocked)
	}
}

// A remove waits for a running add of the same account for as long as that add
// may take: its own wait for the lock plus its in-box commands. If the account
// is still busy then, the remove fails and touches nothing, rather than run
// beside the add.
func TestRemoveCollaborator_BusyAccountIsNotTouched(t *testing.T) {
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error {
		t.Error("jump-server account deleted beside a running add")
		return nil
	}
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
	fake := newAccountBackend()
	fake.accounts[rbAccount] = true
	var wait time.Duration
	cm := &CollaboratorManager{manager: &Manager{incus: fake},
		removeRow: func(context.Context, string, string) error {
			t.Error("row removed beside a running add")
			return nil
		},
		lockAccount: func(ctx context.Context, _, _ string) (func(), error) {
			deadline, _ := ctx.Deadline()
			wait = time.Until(deadline)
			return nil, collaborator.ErrAccountBusy
		}}

	if err := cm.RemoveCollaborator(rbOwner, "alice"); !errors.Is(err, collaborator.ErrAccountBusy) {
		t.Fatalf("err = %v, want ErrAccountBusy", err)
	}
	if fake.userdels != 0 {
		t.Error("in-box account deleted beside a running add")
	}
	if want := accountLockWait + 2*time.Minute; wait > want || wait < want-10*time.Second {
		t.Errorf("remove waits up to %s for the account, want %s", wait, want)
	}
}
