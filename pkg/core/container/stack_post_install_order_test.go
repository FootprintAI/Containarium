package container

import (
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// userTableBackend is a stagesBackend that behaves like a real box in one
// respect: a command that needs the user (`su - <user>`, `usermod ... <user>`)
// fails until the create flow has actually created that user (#4219).
type userTableBackend struct {
	stagesBackend
	userCreated bool
	cmds        [][]string
	userCreateN int // index in cmds of the user-creation script, -1 until seen
}

func newUserTableBackend() *userTableBackend { return &userTableBackend{userCreateN: -1} }

func isCreateUserScript(cmd []string) bool {
	return len(cmd) == 3 && cmd[0] == "/bin/sh" && cmd[1] == "-c" &&
		(strings.Contains(cmd[2], "adduser") || strings.Contains(cmd[2], "useradd"))
}

func (b *userTableBackend) Exec(_ string, cmd []string) error {
	b.cmds = append(b.cmds, cmd)
	if isCreateUserScript(cmd) {
		b.userCreated = true
		b.userCreateN = len(b.cmds) - 1
	}
	return nil
}

func (b *userTableBackend) ExecWithExitCode(_ string, cmd []string) (string, string, int, error) {
	if len(cmd) == 3 && cmd[2] == "command -v cloud-init" {
		return "", "", 1, nil // no cloud-init: skip the wait
	}
	b.cmds = append(b.cmds, cmd)
	if !b.userCreated {
		if len(cmd) >= 3 && cmd[0] == "su" && cmd[1] == "-" {
			return "", "su: user " + cmd[2] + " does not exist or the user entry does not contain all the required fields", 1, nil
		}
		if len(cmd) >= 1 && cmd[0] == "usermod" {
			return "", "usermod: user '" + cmd[len(cmd)-1] + "' does not exist", 6, nil
		}
	}
	return "", "", 0, nil
}

// The docker stack looks for an existing runtime config before writing one.
func (b *userTableBackend) ReadFile(string, string) ([]byte, error) {
	return nil, errors.New("no such file")
}

func (b *userTableBackend) userCmdIndexes() []int {
	var idx []int
	for i, c := range b.cmds {
		if len(c) >= 3 && c[0] == "su" && c[1] == "-" && c[2] == "alice" {
			idx = append(idx, i)
		}
		if len(c) >= 4 && c[0] == "usermod" && c[2] == "docker" {
			idx = append(idx, i)
		}
	}
	return idx
}

// A stack's post-install steps run as the box's user, so they run after the
// user is created: a create of a stack whose steps all succeed carries no
// warning (#4219).
func TestCreate_StackPostInstallRunsAfterTheUserIsCreated(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	for _, stack := range []string{"android-studio", "docker"} {
		t.Run(stack, func(t *testing.T) {
			b := newUserTableBackend()
			opts := stagesOpts()
			opts.Stack = stack
			info, err := NewWithBackend(b).Create(opts)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if len(info.Warnings) != 0 {
				t.Errorf("a create whose stack steps all succeed carries warnings: %v", info.Warnings)
			}
			if b.userCreateN < 0 {
				t.Fatal("the user was never created")
			}
			idx := b.userCmdIndexes()
			if len(idx) == 0 {
				t.Fatalf("stack %q ran no step as the user", stack)
			}
			for _, i := range idx {
				if i < b.userCreateN {
					t.Errorf("a user-level step ran at position %d, before the user was created at %d: %v", i, b.userCreateN, b.cmds[i])
				}
			}
		})
	}
}

// Installing packages is user-independent (it also builds the shared base
// image), so it runs no step as the user.
func TestInstallPackagesCollect_RunsNoStepAsTheUser(t *testing.T) {
	for _, stack := range []string{"android-studio", "docker"} {
		b := newUserTableBackend()
		if _, err := NewWithBackend(b).installPackagesCollect("box-container", false, stack, nil, "alice", ostype.Debian); err != nil {
			t.Fatalf("%s: %v", stack, err)
		}
		if idx := b.userCmdIndexes(); len(idx) != 0 {
			t.Errorf("%s: installPackagesCollect ran user-level steps %v, but the user does not exist yet", stack, idx)
		}
	}
}

// A failing post-install step is still named, with the step's own exit status
// and output rather than a missing-user error.
func TestRunStackUserSteps_NamesTheFailedStepWithItsOwnStatus(t *testing.T) {
	b := &exitCodeBackend{fail: func(c []string) bool {
		return len(c) >= 5 && c[0] == "su" && strings.Contains(c[4], "ANDROID_SDK_ROOT")
	}}
	warnings := NewWithBackend(b).runStackUserSteps("box-container", "android-studio", nil, "alice", ostype.Debian)
	if len(warnings) != 1 {
		t.Fatalf("warnings=%v, want exactly the one failing step", warnings)
	}
	for _, want := range []string{`stack "android-studio" post-install step 2 of 6 failed`, "ANDROID_SDK_ROOT", "exit status 100"} {
		if !strings.Contains(warnings[0], want) {
			t.Errorf("warning %q does not mention %q", warnings[0], want)
		}
	}
}
