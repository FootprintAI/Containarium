package container

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// accountBackend models the in-box account table: adduser/useradd fail when the
// account exists (as the real tools do), userdel removes it, and a command listed
// in failOnce fails once with the given error. It is safe for concurrent adds.
type accountBackend struct {
	exitStatusBackend
	mu       sync.Mutex
	accounts map[string]bool
	gecos    map[string]string
	failOnce map[string]error
	userdels int
}

func newAccountBackend() *accountBackend {
	return &accountBackend{accounts: map[string]bool{}, gecos: map[string]string{}, failOnce: map[string]error{}}
}

// GetContainer reports a running box, so AddCollaborator gets past its checks.
func (f *accountBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	info, err := f.exitStatusBackend.GetContainer(name)
	if err != nil {
		return nil, err
	}
	info.State = "Running"
	return info, nil
}

func (f *accountBackend) Exec(_ string, command []string) error {
	if len(command) == 0 {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	command = boxStep(command)
	name := command[0]
	account := command[len(command)-1]
	if name == "userdel" {
		f.userdels++
	}
	if err, ok := f.failOnce[name]; ok {
		delete(f.failOnce, name)
		if name == "userdel" {
			// The real tool exits non-zero (12: it could not remove the home
			// directory or mail spool) after it has already dropped the passwd entry.
			delete(f.accounts, account)
		}
		return err
	}
	switch name {
	case "adduser", "useradd":
		if f.accounts[account] {
			return &incus.ExitError{Code: 1}
		}
		f.accounts[account] = true
		for i, arg := range command {
			if (arg == "--gecos" || arg == "-c") && i+1 < len(command) {
				f.gecos[account] = command[i+1]
			}
		}
	case "userdel":
		if !f.accounts[account] {
			return &incus.ExitError{Code: userdelNoSuchUser}
		}
		delete(f.accounts, account)
	}
	return nil
}

// ExecWithOutput answers `getent passwd <account>` from the account table.
func (f *accountBackend) ExecWithOutput(_ string, command []string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(command) == 3 && command[0] == "getent" && command[1] == "passwd" {
		account := command[2]
		if !f.accounts[account] {
			return "", "", &incus.ExitError{Code: 2}
		}
		return fmt.Sprintf("%s:x:1001:1001:%s,,,:/home/%s:/bin/bash\n", account, f.gecos[account], account), "", nil
	}
	return "", "", nil
}

const (
	rbOwner   = "owner"
	rbBox     = "owner-container"
	rbAccount = "owner-container-alice"
)

func captureRollbackLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &logs
}

// A step after adduser fails: the account this call created is removed, so an
// immediate retry does not fail at adduser.
func TestCreateCollaboratorUser_FailedLaterStepRollsBackAccount(t *testing.T) {
	for _, step := range []string{"mkdir", "chmod"} {
		t.Run(step, func(t *testing.T) {
			fake := newAccountBackend()
			fake.failOnce[step] = &incus.ExitError{Code: 1}
			cm := &CollaboratorManager{manager: &Manager{incus: fake}}

			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, false); err == nil {
				t.Fatalf("%s failing must fail the create", step)
			}
			if fake.accounts[rbAccount] {
				t.Fatalf("account %q left behind after a failed create", rbAccount)
			}
			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, false); err != nil {
				t.Fatalf("retry after a rolled-back failure must succeed; got %v", err)
			}
		})
	}
}

// A failed rollback is logged, and the original error is still the one returned.
func TestCreateCollaboratorUser_FailedRollbackIsLogged(t *testing.T) {
	logs := captureRollbackLog(t)
	fake := newAccountBackend()
	fake.failOnce["mkdir"] = &incus.ExitError{Code: 1}
	cm := &CollaboratorManager{manager: &Manager{incus: &userdelFailsBackend{accountBackend: fake}}}

	err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, false)
	var exit *incus.ExitError
	if err == nil || !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("want the create failure (mkdir, exit 1), not the rollback's; got %v", err)
	}
	for _, want := range []string{"roll back", rbAccount, "exited with code 12"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log does not mention %q; log = %q", want, logs.String())
		}
	}
}

// userdelFailsBackend makes every userdel exit 12.
type userdelFailsBackend struct{ *accountBackend }

func (f *userdelFailsBackend) Exec(c string, command []string) error {
	if len(command) > 0 && command[0] == "userdel" {
		return &incus.ExitError{Code: 12}
	}
	return f.accountBackend.Exec(c, command)
}

// rowsFor answers the database lookup: a row exists for the given usernames only.
func rowsFor(usernames ...string) func(context.Context, string, string) (*collaborator.Collaborator, error) {
	return func(_ context.Context, container, user string) (*collaborator.Collaborator, error) {
		for _, u := range usernames {
			if u == user {
				return &collaborator.Collaborator{ContainerName: container, CollaboratorUsername: user}, nil
			}
		}
		return nil, collaborator.ErrNotFound
	}
}

// Re-add after a removal whose userdel failed (#4205 criterion 2): the removal
// dropped the row but the account lingers (the box was stopped, so the exec
// failed). It carries the platform's GECOS and has no database row, and the
// caller holds the account lock, so it is the platform's own leftover. An
// immediate re-add succeeds.
func TestCreateCollaboratorUser_ReAddAfterFailedUserdel(t *testing.T) {
	fake := newAccountBackend()
	fake.accounts[rbAccount] = true
	fake.gecos[rbAccount] = "Collaborator " + rbAccount
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rowsFor()}

	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, true); err != nil {
		t.Fatalf("immediate re-add over the platform's own leftover must succeed; got %v", err)
	}
	if !fake.accounts[rbAccount] {
		t.Fatal("account must exist after the re-add")
	}
}

// The same re-add through AddCollaborator: it takes the account lock, so the
// leftover is cleared and the collaborator is back.
func TestAddCollaborator_ReAddAfterFailedUserdel(t *testing.T) {
	stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
	fake := newAccountBackend()
	fake.accounts[rbAccount] = true
	fake.gecos[rbAccount] = "Collaborator " + rbAccount
	rows := newRowTable()
	locks := newAccountLocks()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add, lockAccount: locks.lock}

	if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false); err != nil {
		t.Fatalf("re-add over the platform's own leftover must succeed; got %v", err)
	}
	if !fake.accounts[rbAccount] {
		t.Fatal("account must exist after the re-add")
	}
	if _, err := rows.get(context.Background(), rbBox, "alice"); err != nil {
		t.Fatalf("row missing after the re-add: %v", err)
	}
}

// No account lock, no add: a lock that cannot be taken fails the add before it
// touches the box.
func TestAddCollaborator_NoAccountLockTouchesNothing(t *testing.T) {
	stubHostJumpAccounts(t, func(string, string, string, bool) error {
		t.Error("jump-server account created without the account lock")
		return nil
	})
	fake := newAccountBackend()
	fake.accounts[rbAccount] = true
	fake.gecos[rbAccount] = "Collaborator " + rbAccount
	rows := newRowTable()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
		lockAccount: func(context.Context, string, string) (func(), error) { return nil, errors.New("database unavailable") }}

	if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false); err == nil {
		t.Fatal("an add without the account lock must fail")
	}
	if fake.userdels != 0 || !fake.accounts[rbAccount] {
		t.Fatal("an add without the account lock must not touch the existing account")
	}
}

// An existing account is cleared only when it is provably the platform's: the
// caller holds the account lock, the GECOS is right, and there is no database
// row. Anything else is left untouched and the add fails.
func TestCreateCollaboratorUser_ExistingAccountNotProvablyOurs(t *testing.T) {
	const collab = "alice"
	cases := []struct {
		name   string
		gecos  string
		getRow func(context.Context, string, string) (*collaborator.Collaborator, error)
	}{
		{"foreign GECOS", "Someone Else", rowsFor()},
		{"empty GECOS", "", rowsFor()},
		{"GECOS of another account", "Collaborator owner-container-bob", rowsFor()},
		{"has a database row", "Collaborator " + rbAccount, rowsFor(collab)},
		{"row lookup fails", "Collaborator " + rbAccount, func(context.Context, string, string) (*collaborator.Collaborator, error) {
			return nil, errors.New("database unavailable")
		}},
		{"no way to look up rows", "Collaborator " + rbAccount, nil},
		{"caller does not hold the account lock", "Collaborator " + rbAccount, rowsFor()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureRollbackLog(t)
			fake := newAccountBackend()
			fake.accounts[rbAccount] = true
			fake.gecos[rbAccount] = tc.gecos
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: tc.getRow}

			locked := tc.name != "caller does not hold the account lock"
			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, locked); err == nil {
				t.Fatal("an account that is not provably ours must make the add fail")
			}
			if !fake.accounts[rbAccount] {
				t.Fatal("an account that is not provably ours must not be deleted")
			}
			if strings.Contains(logs.String(), "roll back") {
				t.Errorf("no rollback expected when adduser itself failed; log = %q", logs.String())
			}
		})
	}
}

const rbKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMw0GUYQZVPWxSAC4T8RdKFGqzb8jxbFFM/SB6ILi1Ji alice@laptop"

// rowTable is the collaborator table: Add refuses a duplicate, as the unique key does.
type rowTable struct {
	mu   sync.Mutex
	rows map[string]*collaborator.Collaborator
}

func newRowTable() *rowTable { return &rowTable{rows: map[string]*collaborator.Collaborator{}} }

func (r *rowTable) get(_ context.Context, container, user string) (*collaborator.Collaborator, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.rows[container+"/"+user]; ok {
		return c, nil
	}
	return nil, collaborator.ErrNotFound
}

func (r *rowTable) add(_ context.Context, c *collaborator.Collaborator) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := c.ContainerName + "/" + c.CollaboratorUsername
	if _, ok := r.rows[key]; ok {
		return collaborator.ErrAlreadyExists
	}
	r.rows[key] = c
	return nil
}

// accountLocks is an exclusive lock per account, like the database's advisory
// lock. waiting receives when an acquirer finds the lock held and blocks.
type accountLocks struct {
	mu      sync.Mutex
	held    map[string]chan struct{}
	waiting chan struct{}
}

func newAccountLocks() *accountLocks {
	return &accountLocks{held: map[string]chan struct{}{}, waiting: make(chan struct{}, 1)}
}

func (l *accountLocks) lock(_ context.Context, container, user string) (func(), error) {
	key := container + "/" + user
	for {
		l.mu.Lock()
		busy, ok := l.held[key]
		if !ok {
			done := make(chan struct{})
			l.held[key] = done
			l.mu.Unlock()
			return func() {
				l.mu.Lock()
				delete(l.held, key)
				l.mu.Unlock()
				close(done)
			}, nil
		}
		l.mu.Unlock()
		select {
		case l.waiting <- struct{}{}:
		default:
		}
		<-busy
	}
}

// stubHostJumpAccounts keeps the jump-server account steps off the host.
func stubHostJumpAccounts(t *testing.T, create func(username, box, key string, verbose bool) error) {
	t.Helper()
	stubJumpAccount(t, create)
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error { return nil }
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
}

// A second add for the same collaborator that arrives while the first is still
// between adduser and its database row must not take the first add's account
// for a leftover: it runs no userdel, and the first add's account and row stay.
func TestAddCollaborator_SecondAddMidFlightRunsNoUserdel(t *testing.T) {
	inJumpStep := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	stubHostJumpAccounts(t, func(string, string, string, bool) error {
		first := false
		once.Do(func() { first = true })
		if first {
			close(inJumpStep)
			<-release
		}
		return nil
	})

	fake := newAccountBackend()
	rows := newRowTable()
	locks := newAccountLocks()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add, lockAccount: locks.lock}
	add := func(done chan<- error) {
		_, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false)
		done <- err
	}

	first := make(chan error, 1)
	go add(first)
	<-inJumpStep // the first add has its account and no row yet

	second := make(chan error, 1)
	go add(second)
	var secondErr error
	secondDone := false
	select {
	case <-locks.waiting: // the second add waits for the first
	case secondErr = <-second:
		secondDone = true
	}
	close(release)

	if err := <-first; err != nil {
		t.Fatalf("first add: %v", err)
	}
	if !secondDone {
		secondErr = <-second
	}
	if secondErr == nil {
		t.Error("second add for a live collaborator must fail, as it does on main")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.userdels != 0 {
		t.Errorf("second add ran userdel %d time(s) against an add still in flight", fake.userdels)
	}
	if !fake.accounts[rbAccount] {
		t.Error("the first add's account was removed")
	}
	if _, err := rows.get(context.Background(), rbBox, "alice"); err != nil {
		t.Errorf("the first add's row is missing: %v", err)
	}
}

// A remove that cannot take the account lock (the database is down, say) still
// revokes: it removes the in-box account, the jump-server account and the row,
// and logs that it ran without the lock. Revoking access must never wait on, or
// be refused by, the database.
func TestRemoveCollaborator_NoAccountLockStillRevokes(t *testing.T) {
	logs := captureRollbackLog(t)
	var jumpDeleted []string
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(name string, _ bool) error {
		jumpDeleted = append(jumpDeleted, name)
		return nil
	}
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })

	fake := newAccountBackend()
	fake.accounts[rbAccount] = true
	fake.gecos[rbAccount] = "Collaborator " + rbAccount
	var rowsRemoved []string
	lockCalls := 0
	cm := &CollaboratorManager{manager: &Manager{incus: fake},
		removeRow: func(_ context.Context, container, user string) error {
			rowsRemoved = append(rowsRemoved, container+"/"+user)
			return nil
		},
		lockAccount: func(context.Context, string, string) (func(), error) {
			lockCalls++
			return nil, errors.New("database unavailable")
		}}

	if err := cm.RemoveCollaborator(rbOwner, "alice"); err != nil {
		t.Fatalf("a remove without the account lock must still succeed: %v", err)
	}
	if lockCalls != 1 {
		t.Errorf("remove asked for the account lock %d time(s), want 1", lockCalls)
	}
	if fake.userdels != 1 || fake.accounts[rbAccount] {
		t.Errorf("in-box account must be removed without the lock: userdels=%d, still present=%v", fake.userdels, fake.accounts[rbAccount])
	}
	if len(jumpDeleted) != 1 || jumpDeleted[0] != rbAccount {
		t.Errorf("jump-server account deletions = %v, want [%s]", jumpDeleted, rbAccount)
	}
	if len(rowsRemoved) != 1 || rowsRemoved[0] != rbBox+"/alice" {
		t.Errorf("rows removed = %v, want [%s/alice]", rowsRemoved, rbBox)
	}
	if want := "without the account lock: database unavailable"; !strings.Contains(logs.String(), want) {
		t.Errorf("log must say the remove ran without the lock (%q); got %q", want, logs.String())
	}
}

// A failed rollback of step 1 after step 2 fails (#4244): the in-box account
// removal fails, the failure is logged with the account and the box, and the
// step 2 error is still the one returned, joined with the rollback's.
func TestAddCollaborator_Step2FailedRollbackIsLogged(t *testing.T) {
	logs := captureRollbackLog(t)
	errJump := errors.New("jump server unavailable")
	stubHostJumpAccounts(t, func(string, string, string, bool) error { return errJump })
	fake := newAccountBackend()
	rows := newRowTable()
	cm := &CollaboratorManager{manager: &Manager{incus: &userdelFailsBackend{accountBackend: fake}},
		getRow: rows.get, addRow: rows.add, lockAccount: newAccountLocks().lock}

	_, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false)
	if !errors.Is(err, errJump) {
		t.Fatalf("want the step 2 error; got %v", err)
	}
	var exit *incus.ExitError
	if !errors.As(err, &exit) || exit.Code != 12 {
		t.Errorf("returned error must carry the failed rollback (userdel, exit 12); got %v", err)
	}
	for _, want := range []string{"roll back", rbAccount, fmt.Sprintf("%q", rbBox), "exited with code 12"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log does not mention %q; log = %q", want, logs.String())
		}
	}
}

// A failed rollback of step 2 after step 3 fails (#4244): the jump-server
// account deletion fails, the failure is logged with the account and the box,
// and the step 3 error is still the one returned, joined with the rollback's.
func TestAddCollaborator_Step3FailedRollbackIsLogged(t *testing.T) {
	logs := captureRollbackLog(t)
	stubJumpAccount(t, func(string, string, string, bool) error { return nil })
	errJumpDelete := errors.New("userdel: user is currently used")
	prev := deleteJumpServerAccountFn
	deleteJumpServerAccountFn = func(string, bool) error { return errJumpDelete }
	t.Cleanup(func() { deleteJumpServerAccountFn = prev })
	errRow := errors.New("database unavailable")
	fake := newAccountBackend()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rowsFor(),
		addRow:      func(context.Context, *collaborator.Collaborator) error { return errRow },
		lockAccount: newAccountLocks().lock}

	_, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false)
	if !errors.Is(err, errRow) {
		t.Fatalf("want the step 3 error; got %v", err)
	}
	if !errors.Is(err, errJumpDelete) {
		t.Errorf("returned error must carry the failed jump-server rollback; got %v", err)
	}
	if fake.accounts[rbAccount] {
		t.Errorf("in-box account %q left behind; its rollback did not fail", rbAccount)
	}
	for _, want := range []string{"roll back jump-server account", rbAccount, fmt.Sprintf("%q", rbBox), errJumpDelete.Error()} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log does not mention %q; log = %q", want, logs.String())
		}
	}
}
