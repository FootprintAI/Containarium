package container

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
)

const boxSudoersDir = "/etc/sudoers.d/"

// lateSudoersBackend is accountBackend with a real directory behind the box's
// /etc/sudoers.d: pushes land in it, and the commands that name it run there.
// The first push to it, or the first shell command on it, is held until release
// is closed and only then takes effect, like a call abandoned at the deadline
// that the box still carries out.
type lateSudoersBackend struct {
	*accountBackend
	dir     string
	hold    string // "push" or "install"
	once    sync.Once
	release chan struct{}
	landed  chan struct{}
}

func newLateSudoersBackend(t *testing.T, hold string) *lateSudoersBackend {
	return &lateSudoersBackend{accountBackend: newAccountBackend(), dir: t.TempDir(), hold: hold,
		release: make(chan struct{}), landed: make(chan struct{})}
}

// maybeHold runs call, after release when it is the first of the held kind.
func (f *lateSudoersBackend) maybeHold(kind string, call func() error) error {
	held := false
	if kind == f.hold {
		f.once.Do(func() { held = true })
	}
	if !held {
		return call()
	}
	<-f.release
	defer close(f.landed)
	return call()
}

func (f *lateSudoersBackend) WriteFile(c, path string, content []byte, mode string) error {
	name, ok := strings.CutPrefix(path, boxSudoersDir)
	if !ok {
		return f.accountBackend.WriteFile(c, path, content, mode)
	}
	return f.maybeHold("push", func() error {
		return os.WriteFile(filepath.Join(f.dir, name), content, 0o600)
	})
}

func (f *lateSudoersBackend) Exec(c string, command []string) error {
	args, onSudoers := make([]string, len(command)), false
	for i, arg := range command {
		args[i] = arg
		if name, ok := strings.CutPrefix(arg, boxSudoersDir); ok {
			args[i], onSudoers = filepath.Join(f.dir, name), true
		}
	}
	if !onSudoers {
		return f.accountBackend.Exec(c, command)
	}
	run := func() error { return exec.Command(args[0], args[1:]...).Run() } // #nosec G204 -- test fake, arguments from the code under test
	if command[0] == "sh" {
		return f.maybeHold("install", run)
	}
	return run()
}

// files returns the directory's content, split by whether sudo reads the file:
// it skips names that contain a dot or end in a tilde.
func (f *lateSudoersBackend) files(t *testing.T) (read, skipped map[string]string) {
	t.Helper()
	read, skipped = map[string]string{}, map[string]string{}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		content, err := os.ReadFile(filepath.Join(f.dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") {
			skipped[e.Name()] = string(content)
		} else {
			read[e.Name()] = string(content)
		}
	}
	return read, skipped
}

// #4564: an add with full sudo runs out of time while its sudoers file is being
// put in place, and a retry without sudo succeeds. When the abandoned call takes
// effect after that, the grant must still be the retry's.
func TestAddCollaborator_LateSudoersCallKeepsLatestGrant(t *testing.T) {
	for _, hold := range []string{"push", "install"} {
		t.Run(hold, func(t *testing.T) {
			shrinkCollaboratorBounds(t, 300*time.Millisecond, 10*time.Second, 10*time.Second)
			stubHostJumpAccounts(t, func(string, string, bool) error { return nil })
			fake := newLateSudoersBackend(t, hold)
			release := sync.OnceFunc(func() { close(fake.release) })
			t.Cleanup(release)
			rows := newRowTable()
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}

			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, true, false); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("add with full sudo: err = %v, want a deadline error", err)
			}
			if _, err := rows.get(context.Background(), rbBox, "alice"); !errors.Is(err, collaborator.ErrNotFound) {
				t.Fatalf("the failed add left a row: %v", err)
			}
			addStepsTimeout = 10 * time.Second
			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false); err != nil {
				t.Fatalf("retry without sudo: %v", err)
			}

			assertGrant := func(when, want string) {
				t.Helper()
				read, _ := fake.files(t)
				if len(read) != 1 || read[rbAccount] != want {
					t.Errorf("%s: sudo reads %q, want only %s with\n%s", when, read, rbAccount, want)
				}
			}
			narrow := cm.generateCollaboratorSudoers(rbAccount, rbOwner)
			assertGrant("before the late call", narrow)

			release()
			select {
			case <-fake.landed:
			case <-time.After(10 * time.Second):
				t.Fatal("the held call never took effect")
			}
			assertGrant("after the late call", narrow)

			// The next add clears what the late call left behind.
			if err := fake.accountBackend.Exec(rbBox, []string{"userdel", "-rf", rbAccount}); err != nil {
				t.Fatal(err)
			}
			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, true, false, false); err != nil {
				t.Fatal(err)
			}
			read, skipped := fake.files(t)
			if read[rbAccount] != cm.generateFullSudoers(rbAccount) {
				t.Errorf("a new full-sudo add did not install its grant: %q", read[rbAccount])
			}
			if len(skipped) != 0 {
				t.Errorf("staged files left behind: %q", skipped)
			}
		})
	}
}

// A sudoers file that cannot be put in place fails the add and is rolled back.
func TestCreateCollaboratorUser_FailedSudoersInstallFailsTheCreate(t *testing.T) {
	fake := newAccountBackend()
	fake.failOnce["sh"] = errors.New("exit 1")
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}
	err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, false, false)
	if err == nil || !strings.Contains(err.Error(), "configure sudoers") {
		t.Fatalf("err = %v, want a sudoers failure", err)
	}
	if fake.accounts[rbAccount] {
		t.Error("the failed create left its account behind")
	}
}
