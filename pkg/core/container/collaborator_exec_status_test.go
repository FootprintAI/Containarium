package container

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
)

// boxStep returns the command a collaborator step runs, for the fakes that key on
// its name: what execIfCurrent wraps, or for the claim and removal scripts,
// "claim" and "rm" followed by the script's arguments.
func boxStep(command []string) []string {
	if len(command) > 6 && command[3] == "if-current" {
		return command[6:]
	}
	if len(command) > 4 && command[1] == "-c" && (command[3] == "claim" || command[3] == "rm") {
		return command[3:]
	}
	return command
}

// exitStatusBackend fails any Exec whose first word is in failures, with the
// given error, the way incus.Client.Exec now reports a non-zero exit (#4162).
type exitStatusBackend struct {
	incus.Backend
	failures map[string]error
}

func (f *exitStatusBackend) Exec(_ string, command []string) error {
	if len(command) > 0 {
		return f.failures[boxStep(command)[0]]
	}
	return nil
}

func (f *exitStatusBackend) GetContainer(string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Labels: map[string]string{ostype.OSTypeLabelKey: "ubuntu_2404"}}, nil
}

func (f *exitStatusBackend) WriteFile(string, string, []byte, string) error { return nil }

func (f *exitStatusBackend) ExecWithExitCode(_ string, _ []string) (string, string, int, error) {
	return "", "", 0, nil
}

// userdel exits 6 when the account does not exist. Removing a collaborator whose
// account is already gone has reached the state it asked for: it is not a failure.
func TestRemoveCollaboratorUser_MissingAccountIsNotAnError(t *testing.T) {
	fake := &exitStatusBackend{failures: map[string]error{"userdel": &incus.ExitError{Code: 6}}}
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}

	if err := cm.removeCollaboratorUser("owner-container", "owner-container-alice"); err != nil {
		t.Fatalf("userdel exit 6 (no such user) must count as removed; got %v", err)
	}
}

// Any other non-zero exit (here 12, home directory not removed) is a real failure.
func TestRemoveCollaboratorUser_OtherExitCodeIsAnError(t *testing.T) {
	fake := &exitStatusBackend{failures: map[string]error{"userdel": &incus.ExitError{Code: 12}}}
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}

	err := cm.removeCollaboratorUser("owner-container", "owner-container-alice")
	var exit *incus.ExitError
	if !errors.As(err, &exit) || exit.Code != 12 {
		t.Fatalf("userdel exit 12 must surface as an error wrapping the exit status; got %v", err)
	}
}

// A failed best-effort step (sudoers removal) does not fail the removal but is logged.
func TestRemoveCollaboratorUser_FailedSudoersRemovalIsLogged(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	fake := &exitStatusBackend{failures: map[string]error{"rm": &incus.ExitError{Code: 1}}}
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}

	if err := cm.removeCollaboratorUser("owner-container", "owner-container-alice"); err != nil {
		t.Fatalf("a failed sudoers removal must not fail the removal; got %v", err)
	}
	for _, want := range []string{"sudoers", "owner-container-alice", "exited with code 1"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log does not mention %q; log = %q", want, logs.String())
		}
	}
}

// A must-succeed step of collaborator creation returns the error.
func TestCreateCollaboratorUser_FailedStepReturnsError(t *testing.T) {
	for _, step := range []string{"mkdir", "chmod"} {
		t.Run(step, func(t *testing.T) {
			fake := &exitStatusBackend{failures: map[string]error{step: &incus.ExitError{Code: 1}}}
			cm := &CollaboratorManager{manager: &Manager{incus: fake}}

			err := cm.createCollaboratorUser("owner-container", "owner", "owner-container-alice", nil, false, false, false)
			if err == nil {
				t.Fatalf("%s exiting non-zero must fail the create", step)
			}
		})
	}
}

// A runtime group that does not exist (usermod exit 6) does not fail the create,
// and the failure is logged.
func TestCreateCollaboratorUser_MissingRuntimeGroupIsLogged(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	fake := &exitStatusBackend{failures: map[string]error{"usermod": &incus.ExitError{Code: 6}}}
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}

	// The create may stop later, at the SSH keys step (no real box); what
	// matters here is only the group step before it.
	_ = cm.createCollaboratorUser("owner-container", "owner", "owner-container-alice", nil, false, true, false)
	for _, want := range []string{"docker", "podman", "owner-container-alice", "exited with code 6"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log does not mention %q; log = %q", want, logs.String())
		}
	}
}

// ExecWithOutput answers the read of the add claim: there is none.
func (f *exitStatusBackend) ExecWithOutput(string, []string) (string, string, error) {
	return "", "", nil
}
