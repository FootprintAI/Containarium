//go:build windows

package cmd

import (
	"os/exec"
	"syscall"
)

// detachProcess starts the flush without a console of its own, in a new
// process group, so it neither shows a window nor dies with the agent's
// console when the hook returns.
func detachProcess(c *exec.Cmd) {
	const (
		createNewProcessGroup = 0x00000200
		detachedProcess       = 0x00000008
	)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup | detachedProcess}
}
