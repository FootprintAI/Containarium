package container

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// hookBackend is a Running box whose Exec result a test decides per command.
// Detection probes fail so the box reads as Debian family.
type hookBackend struct {
	incus.Backend
	execs [][]string
	fail  func(cmd []string) error
}

func (b *hookBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Name: name, State: "Running"}, nil
}

func (b *hookBackend) SetConfig(_, _, _ string) error { return nil }

func (b *hookBackend) Exec(_ string, cmd []string) error {
	b.execs = append(b.execs, cmd)
	if cmd[0] == "powershell" || (cmd[0] == "test" && len(cmd) > 2 && strings.Contains(cmd[2], "redhat-release")) {
		return errors.New("not this family")
	}
	if b.fail != nil {
		return b.fail(cmd)
	}
	return nil
}

func (b *hookBackend) ran(prefix ...string) bool {
	for _, c := range b.execs {
		if isCmd(c, prefix...) {
			return true
		}
	}
	return false
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

func isCmd(cmd []string, prefix ...string) bool {
	return len(cmd) >= len(prefix) && strings.Join(cmd[:len(prefix)], " ") == strings.Join(prefix, " ")
}

// #4195: the user-exists check is a probe. A non-zero exit means "no such
// user" and falls back to ubuntu; a failure to run it at all must not.
func TestInstallStack_UserCheck(t *testing.T) {
	t.Run("a missing user falls back to ubuntu", func(t *testing.T) {
		b := &hookBackend{fail: func(cmd []string) error {
			if isCmd(cmd, "id", "alice") {
				return &incus.ExitError{Code: 1}
			}
			return nil
		}}
		if err := NewWithBackend(b).InstallStack("alice", "nodejs"); err != nil {
			t.Fatalf("InstallStack: %v", err)
		}
		if !b.ran("su", "-", "ubuntu", "-c") {
			t.Errorf("post-install did not run as ubuntu: %v", b.execs)
		}
	})
	t.Run("an exec failure is returned, nothing is installed", func(t *testing.T) {
		b := &hookBackend{fail: func(cmd []string) error {
			if isCmd(cmd, "id", "alice") {
				return errors.New("incus unreachable")
			}
			return nil
		}}
		err := NewWithBackend(b).InstallStack("alice", "nodejs")
		if err == nil || !strings.Contains(err.Error(), "incus unreachable") || !strings.Contains(err.Error(), `"alice"`) {
			t.Fatalf("err = %v, want the user check failure naming the user", err)
		}
		if b.ran("apt-get", "update") {
			t.Error("the install went on after the user check failed")
		}
	})
}

// #4195: a package step that runs and exits non-zero fails the install.
func TestInstallStack_PackageStepExitFails(t *testing.T) {
	for _, tc := range []struct {
		name, step, want string
	}{
		{"update", "update", "package repo update failed"},
		{"install", "install", "package install failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &hookBackend{fail: func(cmd []string) error {
				if isCmd(cmd, "apt-get", tc.step) {
					return &incus.ExitError{Code: 100}
				}
				return nil
			}}
			err := NewWithBackend(b).InstallStack("alice", "nodejs")
			var exitErr *incus.ExitError
			if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.As(err, &exitErr) || exitErr.Code != 100 {
				t.Fatalf("err = %v, want %q wrapping exit 100", err, tc.want)
			}
		})
	}
}

// #4195: a failed dev-stack post-install step does not fail the install (the
// stack is installed), but it is logged instead of discarded.
func TestInstallStack_FailedPostInstallIsLogged(t *testing.T) {
	buf := captureLog(t)
	b := &hookBackend{fail: func(cmd []string) error {
		if isCmd(cmd, "su", "-", "alice", "-c") {
			return &incus.ExitError{Code: 7}
		}
		return nil
	}}
	if err := NewWithBackend(b).InstallStack("alice", "nodejs"); err != nil {
		t.Fatalf("InstallStack: %v", err)
	}
	if got := buf.String(); !strings.Contains(got, "stack post-install command failed") || !strings.Contains(got, "code 7") {
		t.Errorf("log = %q, want the failed post-install step with its exit code", got)
	}
}
