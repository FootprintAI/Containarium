//go:build !windows

package cmd

import (
	"os/exec"
	"syscall"
)

// detachProcess puts c in its own session, so it outlives the agent's hook
// and a signal sent to the hook's process group does not reach it.
func detachProcess(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
