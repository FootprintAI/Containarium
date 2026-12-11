package container

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// accountBackend models the in-box account table: adduser/useradd fail when the
// account exists (as the real tools do), userdel removes it, and a command listed
// in failOnce fails once with the given error.
type accountBackend struct {
	exitStatusBackend
	accounts map[string]bool
	gecos    map[string]string
	failOnce map[string]error
}

func newAccountBackend() *accountBackend {
	return &accountBackend{accounts: map[string]bool{}, gecos: map[string]string{}, failOnce: map[string]error{}}
}

func (f *accountBackend) Exec(_ string, command []string) error {
	if len(command) == 0 {
		return nil
	}
	name := command[0]
	account := command[len(command)-1]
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

			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err == nil {
				t.Fatalf("%s failing must fail the create", step)
			}
			if fake.accounts[rbAccount] {
				t.Fatalf("account %q left behind after a failed create", rbAccount)
			}
			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err != nil {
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

	err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false)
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

// Re-add after a removal whose userdel failed (#4205 criterion 2): the account
// lingers, carries the platform's GECOS, and has no database row, so it is the
// platform's own leftover. An immediate re-add succeeds.
func TestCreateCollaboratorUser_ReAddAfterFailedUserdel(t *testing.T) {
	fake := newAccountBackend()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rowsFor()}

	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err != nil {
		t.Fatal(err)
	}
	fake.failOnce["userdel"] = &incus.ExitError{Code: 12}
	if err := cm.removeCollaboratorUser(rbBox, rbAccount); err == nil {
		t.Fatal("removal with a failing userdel must report it")
	}
	// Model a leftover whose passwd entry survived the failed userdel.
	fake.accounts[rbAccount] = true

	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err != nil {
		t.Fatalf("immediate re-add over the platform's own leftover must succeed; got %v", err)
	}
	if !fake.accounts[rbAccount] {
		t.Fatal("account must exist after the re-add")
	}
}

// An existing account is cleared only when it is provably the platform's: right
// GECOS and no database row. Anything else is left untouched and the add fails.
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureRollbackLog(t)
			fake := newAccountBackend()
			fake.accounts[rbAccount] = true
			fake.gecos[rbAccount] = tc.gecos
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: tc.getRow}

			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err == nil {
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
