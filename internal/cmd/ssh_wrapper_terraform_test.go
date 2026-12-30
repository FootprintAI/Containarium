//go:build !windows

package cmd

import (
	"os"
	"os/exec"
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
	m := regexp.MustCompile(`(?s)cat <<'SHELLEOF'\n(.*?\n)SHELLEOF\n`).FindStringSubmatch(readSpotStartupScript(t))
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
// before the daemon restarts on first boot.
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
	if !restartsAfterWakeDropIn(script[loc[1]:]) {
		t.Error("the daemon is not restarted after the wake drop-in is written")
	}
}

func restartsAfterWakeDropIn(after string) bool {
	// The optional SSH authorization block reloads and restarts the daemon separately.
	after, _, found := strings.Cut(after, "# SSH live authorization for direct logins")
	if !found {
		return false
	}
	reload := strings.Index(after, "systemctl daemon-reload")
	return reload >= 0 && strings.Contains(after[reload:], "systemctl restart containarium.service")
}

func TestTerraformSpotWakeRestartIgnoresSSHAuthz(t *testing.T) {
	const commands = "    systemctl daemon-reload\n    systemctl restart containarium.service\n"
	const authz = "# SSH live authorization for direct logins to this backend (#2527).\n" + commands
	if !restartsAfterWakeDropIn(commands + authz) {
		t.Fatal("expected the restart before SSH authorization to count")
	}
	if restartsAfterWakeDropIn("    systemctl daemon-reload\n" + authz) {
		t.Error("the SSH authorization restart counted as the wake restart")
	}
}

// spotScriptBlock returns the part of the startup script that starts with the
// line first and ends with the next line that is exactly last.
func spotScriptBlock(t *testing.T, script, first, last string) string {
	t.Helper()
	m := regexp.MustCompile(`(?sm)^` + regexp.QuoteMeta(first) + `\n.*?^` + regexp.QuoteMeta(last) + `\n`).FindString(script)
	if m == "" {
		t.Fatalf("startup-spot.sh has no block starting with %q", first)
	}
	return m
}

// A host that is already set up keeps its wrapper across boots: a boot only
// warns when it is not the module's copy. The installer stays the upgrade step
// (#4653).
func TestTerraformSpotFastPathWarnsAboutWrapperAndKeepsIt(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	script := strings.NewReplacer("$${", "${", "%%{", "%{").Replace(readSpotStartupScript(t))
	parts := []string{
		"set -euo pipefail",
		// The fast path's other steps change the host; only their calls matter here.
		"reconcile_containarium_binary() { :; }",
		"block_metadata_from_containers() { :; }",
		"containarium_should_start() { false; }",
		"install_box_login_wrapper() { echo INSTALL CALLED; }",
		spotScriptBlock(t, script, "# BEGIN login_wrapper", "# END login_wrapper"),
		spotScriptBlock(t, script, "if [ -f /opt/containarium/.setup_complete ]; then", "fi"),
		"echo FULL INSTALL REACHED",
	}

	const older = "#!/bin/bash\n# an older or hand-edited wrapper\n"
	for _, tc := range []struct {
		name      string
		installed string // "" means no wrapper on the host
		warning   string // "" means none
	}{
		{"installed by the current installer", sshWrapper(t), ""},
		{"different wrapper", older, "differs from the copy in this Terraform module"},
		{"no wrapper", "", "is not installed"}, // the stubbed install writes nothing
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			opt, bin, stubs := filepath.Join(root, "opt"), filepath.Join(root, "bin"), filepath.Join(root, "stubs")
			for _, d := range []string{opt, bin, stubs} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"systemctl", "incus", "sleep"} {
				if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil { // #nosec G306 -- test stub must be executable
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(opt, ".setup_complete"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			wrapper := filepath.Join(bin, "containarium-shell")
			if tc.installed != "" {
				if err := os.WriteFile(wrapper, []byte(tc.installed), 0o755); err != nil { // #nosec G306 -- as installed
					t.Fatal(err)
				}
			}

			// Redirect the host paths, but not inside the wrapper's own text,
			// which is compared byte for byte.
			run := strings.Join(parts, "\n")
			body := sshWrapper(t)
			if !strings.Contains(run, body) {
				t.Fatal("the module's wrapper is not in the login_wrapper block")
			}
			run = strings.Replace(run, body, "@WRAPPER@", 1)
			run = strings.NewReplacer("/opt/containarium/", opt+"/", "/usr/local/bin/", bin+"/").Replace(run)
			run = strings.Replace(run, "@WRAPPER@", body, 1)

			cmd := exec.Command(bash, "-c", run) // #nosec G204 -- the repo's own script
			cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
			b, err := cmd.CombinedOutput()
			out := string(b)
			if err != nil {
				t.Fatalf("fast path: %v\n%s", err, out)
			}
			if !strings.Contains(out, "Fast path complete") || strings.Contains(out, "FULL INSTALL REACHED") {
				t.Errorf("the boot did not finish on the fast path:\n%s", out)
			}
			if want := tc.installed == ""; strings.Contains(out, "INSTALL CALLED") != want {
				t.Errorf("wrapper install called = %v, want %v:\n%s", !want, want, out)
			}
			if tc.warning == "" {
				if strings.Contains(out, "WARNING") {
					t.Errorf("unexpected warning:\n%s", out)
				}
			} else {
				for _, want := range []string{"WARNING", tc.warning, "scripts/setup-ssh-container-proxy.sh"} {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
			}

			got, err := os.ReadFile(wrapper) // #nosec G304 -- test temp dir
			if tc.installed == "" {
				if !os.IsNotExist(err) {
					t.Errorf("the stubbed install wrote a wrapper (read error: %v)", err)
				}
			} else if err != nil || string(got) != tc.installed {
				t.Errorf("the boot changed the installed wrapper (read error: %v)", err)
			}
		})
	}
}

// The first boot still installs the module's wrapper.
func TestTerraformSpotFullInstallWritesWrapper(t *testing.T) {
	_, full, ok := strings.Cut(readSpotStartupScript(t), "# FULL INSTALL: First boot")
	if !ok {
		t.Fatal("startup-spot.sh has no full-install section")
	}
	install := spotScriptBlock(t, readSpotStartupScript(t), "install_box_login_wrapper() {", "# end install_box_login_wrapper")
	if !strings.Contains(full, "\ninstall_box_login_wrapper || true\n") ||
		!strings.Contains(install, "\nmodule_login_wrapper > /usr/local/bin/containarium-shell\nchmod 755 /usr/local/bin/containarium-shell\n") {
		t.Error("the full install does not write the module's wrapper")
	}
}
