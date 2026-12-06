package sshconfig

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// LocalOpenSSHKex returns the KEX algorithms the local `ssh` binary
// implements (`ssh -Q kex`), or nil when there is no ssh on PATH or the
// query fails. The generated config is consumed by that same binary, so
// its own answer — not an assumed OpenSSH version — decides which names
// are safe to write.
func LocalOpenSSHKex() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", "-Q", "kex").Output()
	if err != nil {
		return nil
	}
	return parseKexList(string(out))
}

func parseKexList(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names
}
