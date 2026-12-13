//go:build windows

package cmd

import "os/exec"

// detachProcess is a no-op on Windows: the hook's flush is started without a
// new session and is not waited for.
func detachProcess(*exec.Cmd) {}
