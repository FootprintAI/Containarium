package container

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/incus"
)

const boxSudoersDir = "/etc/sudoers.d/"

// lateSudoersBackend is accountBackend with real directories behind the box's
// /etc/sudoers.d, /run and /home: pushes land in them, and the commands that
// name them run there. The first call of the held kind takes effect only once
// release is closed, like a call abandoned at the deadline that the box still
// carries out. Kinds are "push" and "install" for the sudoers file, "push keys"
// and "place keys" for the SSH keys, "usermod", and "claim" for a replacement of
// the claim file.
type lateSudoersBackend struct {
	*accountBackend
	dir  string // /etc/sudoers.d
	root string // holds run and home, and groups: a file per account
	hold string
	// afterPush, when set, runs after a file push that was not held.
	afterPush func(path string)
	// afterRead, when set, runs after the claim file is read.
	afterRead func()
	once      sync.Once
	release   chan struct{}
	landed    chan struct{}
}

func newLateSudoersBackend(t *testing.T, hold string) *lateSudoersBackend {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("runs the box's scripts, which need flock")
	}
	root, bin := t.TempDir(), t.TempDir()
	for _, d := range []string{"run", "home", "groups"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// usermod records the group; install runs without -o and -g, which need root.
	writeFakeExe(t, bin, "usermod", "#!/bin/sh\necho \"$2\" >>'"+root+"/groups/'\"$3\"\n")
	writeFakeExe(t, bin, "install", `#!/bin/bash
args=()
while [ $# -gt 0 ]; do
  case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
done
exec /usr/bin/install "${args[@]}"
`)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return &lateSudoersBackend{accountBackend: newAccountBackend(), dir: t.TempDir(), root: root, hold: hold,
		release: make(chan struct{}), landed: make(chan struct{})}
}

// local maps a path in the box to the test's directories.
func (f *lateSudoersBackend) local(path string) (string, bool) {
	if name, ok := strings.CutPrefix(path, boxSudoersDir); ok {
		return filepath.Join(f.dir, name), true
	}
	if strings.HasPrefix(path, "/run/") || strings.HasPrefix(path, "/home/") {
		return filepath.Join(f.root, path), true
	}
	return path, false
}

// contents reads a file under root, "" when there is none.
func (f *lateSudoersBackend) contents(t *testing.T, path ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{f.root}, path...)...))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

// staged lists the staged files, of either kind, the box holds.
func (f *lateSudoersBackend) staged(t *testing.T) []string {
	t.Helper()
	var all []string
	for _, dir := range []string{f.dir, filepath.Join(f.root, "run")} {
		names, err := filepath.Glob(filepath.Join(dir, "*.pending-*"))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, names...)
	}
	return all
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
	dst, ok := f.local(path)
	if !ok {
		return f.accountBackend.WriteFile(c, path, content, mode)
	}
	kind := "push"
	if !strings.HasPrefix(path, boxSudoersDir) {
		kind = "push keys"
	}
	err := f.maybeHold(kind, func() error { return os.WriteFile(dst, content, 0o600) })
	if f.afterPush != nil {
		f.afterPush(path)
	}
	return err
}

func (f *lateSudoersBackend) Exec(c string, command []string) error {
	args, mapped := make([]string, len(command)), false
	for i, arg := range command {
		local, ok := f.local(arg)
		args[i], mapped = local, mapped || ok
	}
	step := boxStep(command)
	if !mapped {
		if step[0] == "userdel" {
			account := step[len(step)-1]
			_ = os.Remove(filepath.Join(f.root, "groups", account))
			_ = os.RemoveAll(filepath.Join(f.root, "home", account))
		}
		if step[0] == "adduser" {
			if err := os.MkdirAll(filepath.Join(f.root, "home", step[len(step)-1]), 0o700); err != nil {
				return err
			}
		}
		return f.accountBackend.Exec(c, command)
	}
	run := func() error {
		err := exec.Command(args[0], args[1:]...).Run() // #nosec G204 -- test fake, arguments from the code under test
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return &incus.ExitError{Code: exit.ExitCode()}
		}
		return err
	}
	switch step[0] {
	case "sh":
		return f.maybeHold("install", run)
	case "/bin/sh":
		return f.maybeHold("place keys", run)
	}
	return f.maybeHold(step[0], run)
}

// ExecWithOutput runs the commands that name the box's directories there.
func (f *lateSudoersBackend) ExecWithOutput(c string, command []string) (string, string, error) {
	args, mapped := make([]string, len(command)), false
	for i, arg := range command {
		local, ok := f.local(arg)
		args[i], mapped = local, mapped || ok
	}
	if !mapped {
		return f.accountBackend.ExecWithOutput(c, command)
	}
	out, err := exec.Command(args[0], args[1:]...).Output() // #nosec G204 -- test fake, arguments from the code under test
	if f.afterRead != nil {
		f.afterRead()
	}
	return string(out), "", err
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
			shrinkCollaboratorBounds(t, time.Second, 10*time.Second, 10*time.Second)
			stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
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

// The other staged files go before the rename (#4614). Here an abandoned install
// comes in right after this one's rename: its staged file must be gone, or it
// would put the wider grant back.
func TestInstallSudoers_ClearsOtherStagedFilesBeforeTheRename(t *testing.T) {
	fake := newLateSudoersBackend(t, "")
	late := filepath.Join(fake.dir, rbAccount+".pending-late")
	if err := os.WriteFile(late, []byte("wide"), 0o600); err != nil {
		t.Fatal(err)
	}
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	marker := filepath.Join(bin, "ran")
	writeFakeExe(t, bin, "mv", "#!/bin/sh\n"+mv+" \"$@\" || exit\n: >'"+marker+"'\n"+
		mv+" -f -- '"+late+"' '"+filepath.Join(fake.dir, rbAccount)+"' 2>/dev/null\nexit 0\n")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	cm := &CollaboratorManager{manager: &Manager{incus: fake}}
	if err := cm.installSudoers(rbBox, rbAccount, "narrow"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the late rename was not tried: %v", err)
	}
	if read, _ := fake.files(t); read[rbAccount] != "narrow" {
		t.Errorf("sudoers file = %q, want the latest grant", read[rbAccount])
	}
}

// Removal, and the rollback of a failed add, delete the account's sudoers file
// and what was staged for it, and nothing of another account (#4614).
func TestCollaboratorRemovalAndRollback_DeleteStagedFiles(t *testing.T) {
	cases := map[string]func(t *testing.T, cm *CollaboratorManager, fake *lateSudoersBackend){
		"remove": func(t *testing.T, cm *CollaboratorManager, _ *lateSudoersBackend) {
			if err := cm.RemoveCollaborator(rbOwner, "alice"); err != nil {
				t.Fatal(err)
			}
		},
		"rollback of a finished create": func(_ *testing.T, cm *CollaboratorManager, _ *lateSudoersBackend) {
			_ = cm.rollbackAdd(rbBox, rbAccount, true, errors.New("no row"))
		},
		"rollback inside the create": func(t *testing.T, cm *CollaboratorManager, fake *lateSudoersBackend) {
			// The install fails, so the create's own staged file is still there.
			fake.failOnce["adduser"] = nil // the account is already in the table
			fake.hold = "install"
			shrinkCollaboratorBounds(t, time.Second, 10*time.Second, 10*time.Second)
			if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, true, false, false); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want a deadline error", err)
			}
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
			fake := newLateSudoersBackend(t, "")
			t.Cleanup(func() { close(fake.release) })
			fake.accounts[rbAccount] = true
			other := rbBox + "-alice2.pending-x"
			for _, name := range []string{rbAccount, rbAccount + ".pending-a", rbAccount + ".pending-b", other} {
				if err := os.WriteFile(filepath.Join(fake.dir, name), []byte("grant"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			keys := filepath.Join(fake.root, addSSHKeysStagingPath(rbAccount)+".pending-a")
			if err := os.WriteFile(keys, []byte(rbKey), 0o600); err != nil {
				t.Fatal(err)
			}
			cm := &CollaboratorManager{manager: &Manager{incus: fake},
				removeRow:   func(context.Context, string, string) error { return nil },
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}

			run(t, cm, fake)

			if read, _ := fake.files(t); len(read) != 0 {
				t.Errorf("sudoers files left: %q", read)
			}
			if left := fake.staged(t); len(left) != 1 || filepath.Base(left[0]) != other {
				t.Errorf("staged files left = %q, want only %s", left, other)
			}
		})
	}
}

// #4614: an add with container runtime access and one key runs out of time in a
// late step, and a retry without runtime access and with another key succeeds.
// When the abandoned step reaches the box after that, it must change nothing.
func TestAddCollaborator_LateRuntimeAndKeyStepsAreSkipped(t *testing.T) {
	const oldKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJhZEtleUJhZEtleUJhZEtleUJhZEtleUJhZEtleUJh alice@old"
	for _, hold := range []string{"usermod", "push keys", "place keys"} {
		t.Run(hold, func(t *testing.T) {
			shrinkCollaboratorBounds(t, time.Second, 10*time.Second, 10*time.Second)
			stubHostJumpAccounts(t, func(string, string, string, bool) error { return nil })
			fake := newLateSudoersBackend(t, hold)
			release := sync.OnceFunc(func() { close(fake.release) })
			t.Cleanup(release)
			rows := newRowTable()
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}

			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{oldKey}, false, true); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("first add: err = %v, want a deadline error", err)
			}
			land := func() {
				release()
				select {
				case <-fake.landed:
				case <-time.After(10 * time.Second):
					t.Error("the held call never took effect")
				}
			}
			if hold == "push keys" {
				// The worst moment for a late push: between the retry's push and
				// its install.
				fake.afterPush = func(path string) {
					if strings.HasPrefix(path, "/run/") {
						fake.afterPush = nil
						land()
					}
				}
			}
			addStepsTimeout = 20 * time.Second
			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, false); err != nil {
				t.Fatalf("retry: %v", err)
			}
			land()

			if groups := fake.contents(t, "groups", rbAccount); groups != "" {
				t.Errorf("the late step granted runtime groups: %q", groups)
			}
			if keys := fake.contents(t, "home", rbAccount, ".ssh", "authorized_keys"); keys != rbKey+"\n" {
				t.Errorf("authorized_keys = %q, want the retry's key only", keys)
			}
		})
	}
}

// A late step that is already running in the box holds the claim: a retry starts
// only after it has ended, and so clears what it did.
func TestClaimAdd_WaitsForARunningStep(t *testing.T) {
	fake := newLateSudoersBackend(t, "")
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}
	if err := cm.claimAdd(rbBox, rbAccount, "first"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started, finish := filepath.Join(dir, "started"), filepath.Join(dir, "finish")
	step := make(chan error, 1)
	go func() {
		step <- cm.execIfCurrent(rbBox, rbAccount, "first", "sh", "-c",
			`: >"$1"; while [ ! -e "$2" ]; do sleep 0.02; done`, "sh", started, finish)
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the step did not start")
		}
	}
	claim := make(chan error, 1)
	go func() { claim <- cm.claimAdd(rbBox, rbAccount, "second") }()
	select {
	case err := <-claim:
		t.Errorf("the claim returned (%v) while the step was running", err)
		claim <- err
	case <-time.After(300 * time.Millisecond):
	}
	if err := os.WriteFile(finish, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(<-step, <-claim); err != nil {
		t.Fatal(err)
	}
	if err := cm.execIfCurrent(rbBox, rbAccount, "first", "true"); !errors.Is(err, errSuperseded) {
		t.Errorf("step of the first add: err = %v, want errSuperseded", err)
	}
	if err := cm.execIfCurrent(rbBox, rbAccount, "second", "true"); err != nil {
		t.Errorf("step of the latest add: %v", err)
	}
}

// Losing the claim fails the add, unlike a runtime group the box does not have.
func TestCreateCollaboratorUser_SupersededGroupStepFailsTheCreate(t *testing.T) {
	fake := &exitStatusBackend{failures: map[string]error{"usermod": &incus.ExitError{Code: addSupersededExit}}}
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}
	if err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, nil, false, true, false); !errors.Is(err, errSuperseded) {
		t.Fatalf("err = %v, want errSuperseded", err)
	}
}

// stuckAccountBackend is a box where userdel fails, and with keepFiles the
// removal of the account's files too.
type stuckAccountBackend struct {
	*lateSudoersBackend
	keepFiles bool
}

func (f *stuckAccountBackend) Exec(c string, command []string) error {
	switch step := boxStep(command); {
	case step[0] == "userdel", f.keepFiles && step[0] == "rm":
		return &incus.ExitError{Code: 12}
	}
	return f.lateSudoersBackend.Exec(c, command)
}

// landHeld lets the held call take effect and waits until it has.
func landHeld(t *testing.T, fake *lateSudoersBackend, release func()) {
	t.Helper()
	release()
	select {
	case <-fake.landed:
	case <-time.After(10 * time.Second):
		t.Error("the held call never took effect")
	}
}

// #4723: an abandoned add whose rollback cannot delete the account. Its late
// step must still change nothing.
func TestAddCollaborator_LateStepsAfterFailedRollbackAreSkipped(t *testing.T) {
	for _, tc := range []struct {
		hold      string
		keepFiles bool
	}{{"usermod", false}, {"push keys", true}, {"place keys", true}} {
		t.Run(tc.hold, func(t *testing.T) {
			shrinkCollaboratorBounds(t, time.Second, 10*time.Second, 10*time.Second)
			fake := newLateSudoersBackend(t, tc.hold)
			release := sync.OnceFunc(func() { close(fake.release) })
			t.Cleanup(release)
			cm := &CollaboratorManager{manager: &Manager{incus: &stuckAccountBackend{fake, tc.keepFiles}}}

			err := cm.createCollaboratorUser(rbBox, rbOwner, rbAccount, []string{rbKey}, false, true, false)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("add: err = %v, want a deadline error", err)
			}
			groups := fake.contents(t, "groups", rbAccount)
			landHeld(t, fake, release)

			if got := fake.contents(t, "groups", rbAccount); got != groups {
				t.Errorf("the late step changed the runtime groups from %q to %q", groups, got)
			}
			if keys := fake.contents(t, "home", rbAccount, ".ssh", "authorized_keys"); keys != "" {
				t.Errorf("the late step installed SSH keys: %q", keys)
			}
		})
	}
}

// A removal and the rollback of a finished create also end the earlier add's
// claim, whether or not userdel works.
func TestCollaboratorRemovalAndRollback_ReplaceTheClaim(t *testing.T) {
	for name, run := range map[string]func(cm *CollaboratorManager){
		"remove":   func(cm *CollaboratorManager) { _ = cm.RemoveCollaborator(rbOwner, "alice") },
		"rollback": func(cm *CollaboratorManager) { _ = cm.rollbackAdd(rbBox, rbAccount, false, errors.New("no row")) },
	} {
		t.Run(name, func(t *testing.T) {
			stubHostJumpAccounts(t, func(string, string, bool) error { return nil })
			fake := newLateSudoersBackend(t, "")
			cm := &CollaboratorManager{manager: &Manager{incus: &stuckAccountBackend{lateSudoersBackend: fake}},
				removeRow:   func(context.Context, string, string) error { return nil },
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}
			if err := cm.claimAdd(rbBox, rbAccount, "first"); err != nil {
				t.Fatal(err)
			}
			run(cm)
			if err := cm.execIfCurrent(rbBox, rbAccount, "first", "true"); !errors.Is(err, errSuperseded) {
				t.Errorf("step of the earlier add: err = %v, want errSuperseded", err)
			}
		})
	}
}

// #4723: the claim of an abandoned add, or of an abandoned removal, reaches the
// box while a retry is running. The retry must finish.
func TestAddCollaborator_LateClaimDoesNotCancelARetry(t *testing.T) {
	for _, tc := range []struct {
		name, abandoned string
		// afterRead lands the late claim between the retry's read of the claim
		// and its write, instead of after its claim.
		afterRead bool
	}{
		{name: "add, after the retry claimed", abandoned: "add"},
		{name: "add, while the retry claims", abandoned: "add", afterRead: true},
		{name: "removal, after the retry claimed", abandoned: "remove"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkCollaboratorBounds(t, time.Second, 10*time.Second, time.Second)
			stubHostJumpAccounts(t, func(string, string, bool) error { return nil })
			fake := newLateSudoersBackend(t, "claim")
			release := sync.OnceFunc(func() { close(fake.release) })
			t.Cleanup(release)
			rows := newRowTable()
			cm := &CollaboratorManager{manager: &Manager{incus: fake}, getRow: rows.get, addRow: rows.add,
				removeRow:   func(context.Context, string, string) error { return nil },
				lockAccount: func(context.Context, string, string) (func(), error) { return func() {}, nil }}

			if tc.abandoned == "add" {
				if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, true); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("first add: err = %v, want a deadline error", err)
				}
			} else if err := cm.RemoveCollaborator(rbOwner, "alice"); err != nil {
				t.Fatal(err)
			}
			land := sync.OnceFunc(func() { landHeld(t, fake, release) })
			if tc.afterRead {
				fake.afterRead = land
			} else {
				fake.afterPush = func(string) { land() }
			}
			addStepsTimeout = 20 * time.Second
			if _, err := cm.AddCollaborator(rbOwner, "alice", []string{rbKey}, false, true); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if keys := fake.contents(t, "home", rbAccount, ".ssh", "authorized_keys"); keys != rbKey+"\n" {
				t.Errorf("authorized_keys = %q, want the retry's key", keys)
			}
		})
	}
}

// A late step that hangs in the box does not stop a removal from going on.
func TestRevokeCollaboratorUser_GoesOnPastAHungStep(t *testing.T) {
	old := revokeClaimWait
	revokeClaimWait = time.Second
	t.Cleanup(func() { revokeClaimWait = old })
	fake := newLateSudoersBackend(t, "")
	fake.accounts[rbAccount] = true
	cm := &CollaboratorManager{manager: &Manager{incus: fake}}
	if err := cm.claimAdd(rbBox, rbAccount, "first"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started, finish := filepath.Join(dir, "started"), filepath.Join(dir, "finish")
	step := make(chan error, 1)
	go func() {
		step <- cm.execIfCurrent(rbBox, rbAccount, "first", "sh", "-c",
			`: >"$1"; while [ ! -e "$2" ]; do sleep 0.02; done`, "sh", started, finish)
	}()
	t.Cleanup(func() {
		if err := os.WriteFile(finish, nil, 0o600); err != nil {
			t.Error(err)
		}
		if err := <-step; err != nil {
			t.Error(err)
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the step did not start")
		}
	}
	if err := cm.revokeCollaboratorUser(rbBox, rbAccount); err != nil {
		t.Fatal(err)
	}
	if fake.accounts[rbAccount] {
		t.Error("the account was not removed")
	}
}
