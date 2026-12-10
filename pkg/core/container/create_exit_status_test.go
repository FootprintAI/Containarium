package container

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/limitio"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/ostype"
)

// exitCodeBackend records every command; ExecWithExitCode reports a non-zero
// exit for the commands fail selects. Exec always succeeds, so a step that
// must report its exit status is caught running through Exec instead of an
// exit-status check (#4160, #4162).
type exitCodeBackend struct {
	incus.Backend
	cmds    [][]string
	fail    func(cmd []string) bool // commands that exit non-zero
	execErr error                   // returned alongside exit status 0
}

func (b *exitCodeBackend) Exec(_ string, cmd []string) error {
	b.cmds = append(b.cmds, cmd)
	return nil
}

func (b *exitCodeBackend) ExecWithExitCode(_ string, cmd []string) (string, string, int, error) {
	if len(cmd) == 3 && cmd[2] == "command -v cloud-init" {
		return "", "", 1, nil // no cloud-init: skip the wait
	}
	b.cmds = append(b.cmds, cmd)
	if b.fail != nil && b.fail(cmd) {
		return "", "Reading package lists...\nE: Failed to fetch conmon.deb  404  Not Found\n", 100, nil
	}
	return "", "", 0, b.execErr
}

func (b *exitCodeBackend) WriteFile(string, string, []byte, string) error { return nil }

// The docker stack looks for an existing runtime config before writing one.
func (b *exitCodeBackend) ReadFile(string, string) ([]byte, error) {
	return nil, errors.New("no such file")
}

func isBaseInstall(c []string) bool {
	return len(c) > 2 && c[1] == "install" && slices.Contains(c, "openssh-server")
}

func TestInstallPackages_FailedStepFailsTheCreate(t *testing.T) {
	argv := func(want ...string) func([]string) bool {
		return func(c []string) bool { return slices.Equal(c, want) }
	}
	tests := []struct {
		name    string
		family  ostype.OSFamily
		fail    func([]string) bool
		wantErr string
	}{
		{"apt index update", ostype.Debian, argv("apt-get", "update"), "package repo update failed"},
		{"curl and gpg", ostype.Debian, argv("apt-get", "install", "-y", "curl", "gpg"), "failed to install prerequisites"},
		{"base packages", ostype.Debian, isBaseInstall, "package install failed"},
		{"base packages on rhel", ostype.RHEL, isBaseInstall, "package install failed"},
		{"enable podman", ostype.Debian, argv("systemctl", "enable", "podman"), "failed to enable podman"},
		{"start podman", ostype.Debian, argv("systemctl", "start", "podman"), "failed to start podman"},
		{"restart sshd", ostype.Debian, argv("systemctl", "restart", "ssh"), "failed to restart ssh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &exitCodeBackend{fail: tt.fail}
			err := NewWithBackend(b).installPackages("box-container", true, "", nil, "", tt.family)
			if err == nil {
				t.Fatalf("a command that exits non-zero must fail the create; ran %v", b.cmds)
			}
			// The caller has to be able to see which step failed and why.
			for _, want := range []string{tt.wantErr, "exit status 100", "404  Not Found"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

// Podman comes from the distribution: box creation must not depend on a
// third-party repository being consistent (#4160).
func TestInstallPackages_PodmanComesFromTheDistribution(t *testing.T) {
	for _, family := range []ostype.OSFamily{ostype.Debian, ostype.RHEL} {
		t.Run(string(family), func(t *testing.T) {
			b := &exitCodeBackend{}
			if err := NewWithBackend(b).installPackages("box-container", true, "", nil, "", family); err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(b.cmds, isBaseInstall)
			if i < 0 || !slices.Contains(b.cmds[i], "podman") {
				t.Fatalf("podman is not in the base package install; ran %v", b.cmds)
			}
			for _, c := range b.cmds {
				line := strings.Join(c, " ")
				if strings.Contains(line, "kubic") || strings.Contains(line, "opensuse.org") {
					t.Errorf("third-party podman repository still used: %s", line)
				}
			}
		})
	}
}

// Stack pre-install steps pipe curl into gpg, so both must be there before
// them, with or without podman.
func TestInstallPackages_StackGetsCurlAndGPGWithoutPodman(t *testing.T) {
	b := &exitCodeBackend{}
	if err := NewWithBackend(b).installPackages("box-container", false, "docker", nil, "alice", ostype.Debian); err != nil {
		t.Fatal(err)
	}
	prereq := slices.IndexFunc(b.cmds, func(c []string) bool {
		return slices.Equal(c, []string{"apt-get", "install", "-y", "curl", "gpg"})
	})
	repo := slices.IndexFunc(b.cmds, func(c []string) bool {
		return strings.Contains(strings.Join(c, " "), "download.docker.com")
	})
	if prereq < 0 || repo < 0 || prereq > repo {
		t.Fatalf("curl and gpg must be installed before the stack's repo step; prereq=%d repo=%d ran %v", prereq, repo, b.cmds)
	}
}

// Output over the capture cap is reported as an error next to exit status 0.
// A chatty but successful install must not fail the create.
func TestExecChecked_TruncatedOutputOfASuccessfulCommandIsNotAFailure(t *testing.T) {
	b := &exitCodeBackend{execErr: fmt.Errorf("stdout: %w", limitio.ErrTooLarge)}
	if err := NewWithBackend(b).execChecked("box-container", []string{"apt-get", "update"}); err != nil {
		t.Fatalf("want success, got %v", err)
	}
}
