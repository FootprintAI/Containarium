package container

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// incusSudoPath is the incus binary a tenant account's sudoers entry names.
const incusSudoPath = "/usr/bin/incus"

// tenantSudoersDir and visudoCheck are variables so tests can use a temp
// directory and a fake validator.
var (
	tenantSudoersDir = "/etc/sudoers.d"
	visudoCheck      = func(path string) error {
		out, err := exec.Command("visudo", "-cf", path).CombinedOutput() // #nosec G204 -- path is built from a validated username
		if err != nil {
			return fmt.Errorf("visudo -cf %s: %w: %s", path, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

// tenantContainerName is the container a host account reaches. It mirrors
// containarium-shell: "<login>-container", except that a collaborator login,
// "<owner>-container-<collaborator>", reaches the owner's container.
func tenantContainerName(login string) string {
	if i := strings.LastIndex(login, "-container-"); i >= 0 {
		return login[:i] + "-container"
	}
	return login + "-container"
}

// tenantSudoersContent is what a tenant host account may run as root: the five
// incus calls containarium-shell makes, on that account's own container only.
// It replaces an entry that allowed every incus subcommand on every container.
// The username has been through isValidUsername (letters, digits, dash,
// underscore), so it is safe in a sudoers line.
func tenantSudoersContent(login string) string {
	c := tenantContainerName(login)
	cmds := []string{
		fmt.Sprintf("%s info %s", incusSudoPath, c),
		fmt.Sprintf("%s start %s", incusSudoPath, c),
		fmt.Sprintf("%s exec %s *", incusSudoPath, c),
		fmt.Sprintf("%s config set %s user.containarium.last_started_at *", incusSudoPath, c),
		fmt.Sprintf("%s config unset %s user.containarium.stopped_at", incusSudoPath, c),
	}
	return fmt.Sprintf("%s ALL=(root) NOPASSWD: %s\n", login, strings.Join(cmds, ", "))
}

// installTenantSudoers writes a tenant account's sudoers entry. The content is
// written to a dot-named file (sudo ignores it), checked with visudo -cf, and
// only then renamed into place, so sudo never reads an invalid file.
//
// With replace false an existing file is left alone: accounts that already
// exist keep the entry they have until an operator rewrites it. If the check
// fails the existing file, if any, is kept and the error is returned, so a new
// account is not created with a broken or a wider entry.
func installTenantSudoers(login string, replace bool) error {
	if !isValidUsername(login) {
		return fmt.Errorf("invalid username: %s", login)
	}
	final := filepath.Join(tenantSudoersDir, "containarium-"+login)
	if !replace {
		if _, err := os.Stat(final); err == nil {
			return nil
		}
	}
	tmp := filepath.Join(tenantSudoersDir, ".containarium-"+login+".new")
	if err := os.WriteFile(tmp, []byte(tenantSudoersContent(login)), 0o440); err != nil { // #nosec G306 -- sudoers requires 0440
		return fmt.Errorf("write sudoers: %w", err)
	}
	if err := visudoCheck(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("sudoers entry for %s rejected: %w", login, err)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install sudoers: %w", err)
	}
	return nil
}
