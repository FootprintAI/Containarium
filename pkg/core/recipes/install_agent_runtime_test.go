package recipes

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runInstallScript runs scripts/install-agent-runtime.sh hermetically: artifacts
// come from a file:// base, PREFIX/APP_DIR point at temp dirs, and npm is a stub
// (the real one would hit the network). Returns the script's combined output,
// its error, and the PREFIX dir.
// bundleHelpers are helpers/<name> scripts added to the bundle.
func runInstallScript(t *testing.T, withMCPServer bool, bundleHelpers ...string) (out string, prefix string, err error) {
	t.Helper()
	for _, tool := range []string{"bash", "curl", "tar", "flock"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	art := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(art, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("agent-box-linux-amd64", "#!/bin/sh\necho agent-box\n", 0o755)
	if withMCPServer {
		write("mcp-server-linux-amd64", "#!/bin/sh\necho mcp-server\n", 0o755)
	}
	// A real tarball with the two things the script extracts.
	stage := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stage, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"dist/index.js", "dist/credential-state-cli.js", "package.json"} {
		if err := os.WriteFile(filepath.Join(stage, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries := []string{"dist", "package.json"}
	if len(bundleHelpers) > 0 {
		if err := os.MkdirAll(filepath.Join(stage, "helpers"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, h := range bundleHelpers {
			if err := os.WriteFile(filepath.Join(stage, "helpers", h), []byte("#!/bin/sh\necho "+h+"\n"), 0o755); err != nil { //nolint:gosec // test stand-in
				t.Fatal(err)
			}
		}
		entries = append(entries, "helpers")
	}
	tarArgs := append([]string{"-czf", filepath.Join(art, "agent-runtime-bundle.tar.gz"), "-C", stage}, entries...)
	if out, err := exec.Command("tar", tarArgs...).CombinedOutput(); err != nil { //nolint:gosec // test-only, temp paths

		t.Fatalf("tar: %v\n%s", err, out)
	}

	writeSums(t, art)

	stubs := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubs, "npm"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var appDir string
	prefix, appDir = t.TempDir(), t.TempDir()

	cmd := exec.Command("bash", "../../../scripts/install-agent-runtime.sh") //nolint:gosec // test-only, fixed path
	cmd.Env = append(os.Environ(),
		"ARTIFACT_BASE_URL=file://"+art, "PREFIX="+prefix, "APP_DIR="+appDir,
		"PATH="+stubs+":"+os.Getenv("PATH"))
	combined, runErr := cmd.CombinedOutput()
	err = runErr
	return string(combined), prefix, err
}

// The platform MCP is mounted in-box (#1922 D4) by spawning `mcp-server`; the
// daemon seeds the mount whether or not the binary exists, so the install must
// actually put it on PATH beside agent-box.
func TestInstallAgentRuntime_ShipsMCPServer(t *testing.T) {
	out, prefix, err := runInstallScript(t, true)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	for _, bin := range []string{"agent-box", "mcp-server", "agent-runtime", "agent-runtime-credential-state"} {
		fi, statErr := os.Stat(filepath.Join(prefix, bin))
		if statErr != nil {
			t.Errorf("%s not installed: %v", bin, statErr)
		} else if fi.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable (mode %v)", bin, fi.Mode())
		}
	}
}

// An older/partial release without the mcp-server asset must not take the whole
// agent box down — boxes not bound to a tracker never needed it — but the gap
// must be loud, not silent.
func TestInstallAgentRuntime_MissingMCPServerIsNonFatalButLoud(t *testing.T) {
	out, prefix, err := runInstallScript(t, false)
	if err != nil {
		t.Fatalf("a missing mcp-server asset must not fail the install: %v\n%s", err, out)
	}
	if _, statErr := os.Stat(filepath.Join(prefix, "agent-runtime")); statErr != nil {
		t.Errorf("agent-runtime launcher missing — the essential install was skipped: %v", statErr)
	}
	if !strings.Contains(out, "mcp-server") || !strings.Contains(strings.ToLower(out), "tracker") {
		t.Errorf("output does not warn that tracker tools won't work:\n%s", out)
	}
	if _, statErr := os.Stat(filepath.Join(prefix, "mcp-server")); statErr == nil {
		t.Error("a partial mcp-server file was left behind after a failed download")
	}
}

// --no-agent-runtime installs agent-box + mcp-server only: no Node bundle, no
// launcher. Existing callers (no flag) are covered by the tests above.
func TestInstallAgentRuntime_NoAgentRuntimeFlag(t *testing.T) {
	art := t.TempDir()
	for _, n := range []string{"agent-box-linux-amd64", "mcp-server-linux-amd64"} {
		if err := os.WriteFile(filepath.Join(art, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeSums(t, art)
	// No bundle in the artifact dir: if the script tried to fetch it, it fails.
	prefix, appDir := t.TempDir(), filepath.Join(t.TempDir(), "app")
	cmd := exec.Command("bash", "../../../scripts/install-agent-runtime.sh", "--no-agent-runtime") //nolint:gosec // test-only, fixed path
	cmd.Env = append(os.Environ(), "ARTIFACT_BASE_URL=file://"+art, "PREFIX="+prefix, "APP_DIR="+appDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--no-agent-runtime failed: %v\n%s", err, out)
	}
	for _, bin := range []string{"agent-box", "mcp-server"} {
		if _, err := os.Stat(filepath.Join(prefix, bin)); err != nil {
			t.Errorf("%s not installed: %v", bin, err)
		}
	}
	if _, err := os.Stat(filepath.Join(prefix, "agent-runtime")); err == nil {
		t.Error("agent-runtime launcher must not be installed with --no-agent-runtime")
	}
	if _, err := os.Stat(appDir); err == nil {
		t.Error("APP_DIR must not be created with --no-agent-runtime")
	}
}

func TestInstallAgentRuntime_UnknownFlagRejected(t *testing.T) {
	cmd := exec.Command("bash", "../../../scripts/install-agent-runtime.sh", "--bogus") //nolint:gosec // test-only, fixed path
	cmd.Env = append(os.Environ(), "ARTIFACT_BASE_URL=file:///nonexistent")
	if err := cmd.Run(); err == nil {
		t.Error("unknown flag must fail")
	}
}

// The bundle's helpers/ (agent-python, agent-test; #3491) land on PATH,
// executable; a bundle without helpers/ (an older release) still installs, as the tests above
// show — the recipe's toolchain step is what refuses a missing helper.
func TestInstallAgentRuntime_InstallsBundledHelpers(t *testing.T) {
	out, prefix, err := runInstallScript(t, true, "agent-python", "agent-test")
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	for _, h := range []string{"agent-python", "agent-test"} {
		fi, statErr := os.Stat(filepath.Join(prefix, h))
		if statErr != nil {
			t.Fatalf("%s not installed: %v\n%s", h, statErr, out)
		}
		if fi.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable (mode %v)", h, fi.Mode())
		}
	}
}

// writeSums writes the SHA256SUMS.txt a release publishes, over what is in art.
func writeSums(t *testing.T, art string) {
	t.Helper()
	entries, err := os.ReadDir(art)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		body, err := os.ReadFile(filepath.Join(art, e.Name())) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(sha256Hex(body) + "  " + e.Name() + "\n")
	}
	if err := os.WriteFile(filepath.Join(art, "SHA256SUMS.txt"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// agent-box is the hook that enforces a run's command policy, and the installer
// runs as root: it is installed only once its digest is checked, by rename, and
// a refused download leaves the installed file alone (#4481).
func TestInstallAgentRuntime_ChecksAgentBoxDigest(t *testing.T) {
	const old, next = "#!/bin/sh\necho old\n", "#!/bin/sh\necho next\n"
	digest := sha256Hex([]byte(next))
	for _, tc := range []struct {
		name      string
		asset     string // "" is no agent-box asset
		installed string // "" is a fresh box
		sums      bool   // publish SHA256SUMS.txt for the asset
		envDigest string
		tamper    bool // change the asset after its sum is published
		wantErr   string
		want      string
	}{
		{name: "digest from SHA256SUMS.txt", asset: next, installed: old, sums: true, want: next},
		{name: "digest from the environment", asset: next, installed: old, envDigest: digest, want: next},
		{name: "environment wins over the release file", asset: next, installed: old, sums: true, envDigest: strings.Repeat("0", 64), wantErr: "does not match", want: old},
		{name: "tampered download", asset: next, installed: old, sums: true, tamper: true, wantErr: "does not match", want: old},
		{name: "tampered download on a fresh box", asset: next, sums: true, tamper: true, wantErr: "does not match"},
		{name: "no digest anywhere", asset: next, installed: old, wantErr: "no sha256", want: old},
		{name: "malformed digest", asset: next, installed: old, envDigest: "abc", wantErr: "64 lower-case hex", want: old},
		{name: "current box downloads nothing", installed: next, envDigest: digest, want: next},
		{name: "failed download", installed: old, envDigest: digest, wantErr: "agent-box", want: old},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tool := range []string{"bash", "curl"} {
				if _, err := exec.LookPath(tool); err != nil {
					t.Skipf("%s not available", tool)
				}
			}
			art, prefix := t.TempDir(), t.TempDir()
			write := func(path, body string) {
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil { //nolint:gosec // test stand-in
					t.Fatal(err)
				}
			}
			if tc.asset != "" {
				write(filepath.Join(art, "agent-box-linux-amd64"), tc.asset)
			}
			if tc.sums {
				writeSums(t, art)
			}
			if tc.tamper {
				write(filepath.Join(art, "agent-box-linux-amd64"), tc.asset+"# changed\n")
			}
			installed := filepath.Join(prefix, "agent-box")
			if tc.installed != "" {
				write(installed, tc.installed)
			}
			cmd := exec.Command("bash", "../../../scripts/install-agent-runtime.sh", "--no-agent-runtime") //nolint:gosec // test-only, fixed path
			cmd.Env = append(os.Environ(), "ARTIFACT_BASE_URL=file://"+art, "PREFIX="+prefix, "AGENT_BOX_SHA256="+tc.envDigest)
			out, err := cmd.CombinedOutput()
			if tc.wantErr == "" && err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(string(out), tc.wantErr)) {
				t.Fatalf("err = %v, want failure mentioning %q\n%s", err, tc.wantErr, out)
			}
			got, readErr := os.ReadFile(installed) //nolint:gosec // test temp dir
			if tc.want == "" {
				if readErr == nil {
					t.Fatalf("installed %q on a refusal", got)
				}
			} else if string(got) != tc.want {
				t.Fatalf("agent-box = %q, want %q", got, tc.want)
			}
			if fi, err := os.Stat(installed); err == nil && fi.Mode().Perm() != 0o755 {
				t.Errorf("mode = %v, want 0755", fi.Mode())
			}
			leftovers, _ := filepath.Glob(filepath.Join(prefix, ".agent-box.*"))
			if len(leftovers) != 0 {
				t.Errorf("left behind %v", leftovers)
			}
		})
	}
}
