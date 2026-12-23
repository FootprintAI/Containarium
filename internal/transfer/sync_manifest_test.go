//go:build !windows

package transfer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The container runs the manifest script in a login shell, where "exit" runs
// ~/.bash_logout. The stock Ubuntu file ends in a command that fails without a
// console, and under "set -e" that became the script's status (#4576).
func TestRemoteManifestScript_LoginShellWithFailingLogout(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	for name, exists := range map[string]bool{"missing directory": false, "existing directory": true} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".bash_logout"), []byte("false\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(home, "work dir")
			if exists {
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(bash, "-l", "-c", remoteManifestScript(dir)) // #nosec G204 -- test-owned path
			cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("manifest script: %v\n%s", err, stderr.String())
			}
			if len(out) != 0 {
				t.Errorf("manifest of an empty directory = %q, want nothing", out)
			}
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				t.Errorf("remote directory was not created: %v", err)
			}
		})
	}
}
