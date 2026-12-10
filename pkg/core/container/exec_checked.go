package container

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/footprintai/containarium/internal/limitio"
)

// execErrorTail is how much of a failed command's output goes into its error.
const execErrorTail = 600

// execChecked runs command in the box and fails if it exits non-zero.
//
// incus.Backend.Exec also fails on a non-zero exit (#4162), but its error
// carries only the exit code. execChecked puts the tail of the command's
// output into the error too, so provisioning steps use it (#4160).
func (m *Manager) execChecked(containerName string, command []string) error {
	stdout, stderr, exitCode, err := m.incus.ExecWithExitCode(containerName, command)
	if exitCode != 0 {
		out := strings.TrimSpace(stderr)
		if out == "" {
			out = strings.TrimSpace(stdout)
		}
		if len(out) > execErrorTail {
			out = "..." + out[len(out)-execErrorTail:]
		}
		return errors.Join(fmt.Errorf("exit status %d: %s", exitCode, out), err)
	}
	// Output past the capture cap is reported as an error even though the
	// command itself succeeded.
	if errors.Is(err, limitio.ErrTooLarge) {
		return nil
	}
	return err
}

// execBestEffort runs a step whose failure must not fail provisioning, and
// logs the failure so a later problem can be traced to it.
func (m *Manager) execBestEffort(containerName, step string, command []string) {
	if err := m.execChecked(containerName, command); err != nil {
		log.Printf("Warning: %s on %q: %v", step, containerName, err)
	}
}
