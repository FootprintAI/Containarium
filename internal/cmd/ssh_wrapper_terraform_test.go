//go:build !windows

package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Terraform spot startup script carries its own copy of the login wrapper
// and of the wake-socket drop-in, so that the module stays self-contained.
// These keep the copies equal to what setup-ssh-container-proxy.sh installs
// (#4642).

func readSpotStartupScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "containarium", "scripts", "startup-spot.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTerraformSpotWrapperMatchesInstaller(t *testing.T) {
	m := regexp.MustCompile(`(?s)cat > /usr/local/bin/containarium-shell <<'SHELLEOF'\n(.*?\n)SHELLEOF\n`).FindStringSubmatch(readSpotStartupScript(t))
	if m == nil {
		t.Fatal("no wrapper heredoc in startup-spot.sh")
	}
	// The file is a Terraform template: an unescaped ${ or %{ is read by
	// Terraform, not by the host's shell.
	if rest := strings.NewReplacer("$${", "", "%%{", "").Replace(m[1]); strings.Contains(rest, "${") || strings.Contains(rest, "%{") {
		t.Error("the wrapper has a ${ or %{ that is not escaped for templatefile")
	}
	got := strings.Split(strings.NewReplacer("$${", "${", "%%{", "%{").Replace(m[1]), "\n")
	want := strings.Split(sshWrapper(t), "\n")
	for i := 0; i < len(got) || i < len(want); i++ {
		var g, w string
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g != w {
			t.Fatalf("wrapper line %d differs; copy the SHELLEOF block of setup-ssh-container-proxy.sh into startup-spot.sh, writing ${ as $${\nstartup-spot.sh: %q\ninstaller:       %q", i+1, g, w)
		}
	}
}

// A host built by Terraform needs the daemon's wake-socket directory, set
// before the daemon's last restart so that it takes effect on first boot.
func TestTerraformSpotProvidesWakeSocketDirectory(t *testing.T) {
	dropin := regexp.MustCompile(`(?s)cat > /etc/systemd/system/containarium\.service\.d/50-containarium-ssh-wake\.conf <<\s*'WAKEEOF'\n(.*?\n)WAKEEOF\n`)
	want := dropin.FindStringSubmatch(readSSHProxyScript(t))
	if want == nil {
		t.Fatal("no wake drop-in in setup-ssh-container-proxy.sh")
	}
	script := readSpotStartupScript(t)
	loc := dropin.FindStringSubmatchIndex(script)
	if loc == nil {
		t.Fatal("startup-spot.sh does not write the wake drop-in")
	}
	if got := script[loc[2]:loc[3]]; got != want[1] {
		t.Errorf("wake drop-in = %q, want %q", got, want[1])
	}
	after := script[loc[1]:]
	reload := strings.Index(after, "systemctl daemon-reload")
	if reload < 0 || !strings.Contains(after[reload:], "systemctl restart containarium.service") {
		t.Error("the daemon is not restarted after the wake drop-in is written")
	}
}
