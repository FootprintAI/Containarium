//go:build !windows && !containarium_client

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/boxwake"
)

// With no daemon to ask, the command fails, so the login wrapper refuses the
// session.
func TestSSHWake_NoDaemonFails(t *testing.T) {
	was := sshWakeSocket
	t.Cleanup(func() { sshWakeSocket = was })
	sshWakeSocket = filepath.Join(t.TempDir(), "wake.sock")
	cmd := testCmd()
	if err := runSSHWake(cmd, nil); err == nil || !strings.Contains(err.Error(), "not answering") {
		t.Errorf("err = %v, want the daemon reported as not answering", err)
	}
}

// The socket's directory is the one systemd creates for the daemon, in new
// units, in the shipped copy of the unit, and in the drop-in the wrapper's
// installer writes for older ones.
func TestWakeSocketDirectoryIsProvidedBySystemd(t *testing.T) {
	want := "\nRuntimeDirectory=" + strings.TrimPrefix(filepath.Dir(boxwake.SocketPath), "/run/") + "\nRuntimeDirectoryMode=0755\n"
	if !strings.Contains(systemdServiceTemplate, want) {
		t.Errorf("the daemon unit lacks %q", want)
	}
	shipped, err := os.ReadFile(filepath.Join("..", "..", "scripts", "containarium.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shipped), want) {
		t.Errorf("scripts/containarium.service lacks %q", want)
	}
	script := readSSHProxyScript(t)
	if !strings.Contains(script, want) {
		t.Errorf("setup-ssh-container-proxy.sh lacks %q", want)
	}
	if !strings.Contains(script, `WAKE_SOCKET="`+boxwake.SocketPath+`"`) {
		t.Error("setup-ssh-container-proxy.sh checks a different socket path")
	}
}
