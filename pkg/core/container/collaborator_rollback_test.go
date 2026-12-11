package container

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// accountBackend models the in-box account table: adduser/useradd fail when the
// account exists (as the real tools do), userdel removes it, and a command listed
// in failOnce fails once with the given error.
type accountBackend struct {
	exitStatusBackend
	accounts map[string]bool
	failOnce map[string]error
}

func newAccountBackend() *accountBackend {
	return &accountBackend{accounts: map[string]bool{}, failOnce: map[string]error{}}
}

func (f *accountBackend) Exec(_ string, command []string) error {
	if len(command) == 0 {
		return nil
	}
	name := command[0]
	if err, ok := f.failOnce[name]; ok {
		delete(f.failOnce, name)
		return err
	}
	account := command[len(command)-1]
	switch name {
	case "adduser", "useradd":
		if f.accounts[account] {
			return &incus.ExitError{Code: 1}
		}
		f.accounts[account] = true
	case "userdel":
		if !f.accounts[account] {
			return &incus.ExitError{Code: userdelNoSuchUser}
		}
		delete(f.accounts, account)
	}
	return nil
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

// Re-add after a removal whose userdel failed: the account lingers, so adduser
// fails and the account is not ours to delete (nothing was created). Once the
// removal is redone, the re-add succeeds.
func TestCreateCollaboratorUser_ReAddAfterFailedUserdel(t *testing.T) {
	logs := captureRollbackLog(t)
	fake := newAccountBackend()
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}

	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err != nil {
		t.Fatal(err)
	}
	fake.failOnce["userdel"] = &incus.ExitError{Code: 12}
	if err := cm.removeCollaboratorUser(rbBox, rbAccount); err == nil {
		t.Fatal("removal with a failing userdel must report it")
	}
	if !fake.accounts[rbAccount] {
		t.Fatal("test setup: account should linger after the failed userdel")
	}

	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err == nil {
		t.Fatal("re-add over a lingering account must fail at adduser")
	}
	if !fake.accounts[rbAccount] {
		t.Fatal("an account this call did not create must not be deleted")
	}
	if strings.Contains(logs.String(), "roll back") {
		t.Errorf("no rollback expected when adduser itself failed; log = %q", logs.String())
	}

	if err := cm.removeCollaboratorUser(rbBox, rbAccount); err != nil {
		t.Fatal(err)
	}
	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false); err != nil {
		t.Fatalf("re-add after the removal is redone must succeed; got %v", err)
	}
}
