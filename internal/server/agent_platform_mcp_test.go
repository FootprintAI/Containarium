package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// platformMCPFixturePath is the fixture BOTH this suite and agent-runtime's
// seed.test.ts pin: the daemon writes exactly this shape and the runtime
// parses exactly this shape, so a change to either side that isn't mirrored
// fails a test on the other. See docs/architecture/agent-tracker-broker.md
// ("daemon <-> in-box runtime" contract row).
const platformMCPFixturePath = "../../agent-runtime/fixtures/platform_mcp.json"

func TestPlatformMCPSeed_MatchesSharedFixture(t *testing.T) {
	want, err := os.ReadFile(platformMCPFixturePath)
	if err != nil {
		t.Fatalf("read shared fixture: %v", err)
	}
	got, err := json.Marshal(platformMCPSeed{
		Command:   "env",
		Args:      []string{platformMCPAllowInsecureEnv + "=true", "mcp-server"},
		ServerURL: "http://10.9.8.1:8080",
		TokenFile: "/etc/containarium/agent/runs/run-1/token",
		Tools:     "tracker_*",
	})
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	if err := json.Unmarshal(want, &a); err != nil {
		t.Fatalf("fixture is not JSON: %v", err)
	}
	if err := json.Unmarshal(got, &b); err != nil {
		t.Fatal(err)
	}
	wa, _ := json.Marshal(a)
	wb, _ := json.Marshal(b)
	if string(wa) != string(wb) {
		t.Errorf("daemon shape drifted from the shared fixture\n daemon: %s\nfixture: %s", wb, wa)
	}
}

func TestPlatformMCPSeedScript_OnlyWhenRunIsBoundToAConnection(t *testing.T) {
	if _, ok := platformMCPSeedScript("/seed", 8080, ""); ok {
		t.Error("script produced for a run with no tracker connection — an unbound run must get no tracker tools")
	}
	if _, ok := platformMCPSeedScript("/seed", 0, "default"); ok {
		t.Error("script produced with no known daemon port — the URL would be unusable")
	}
	if _, ok := platformMCPSeedScript("/seed", 8080, "default"); !ok {
		t.Error("no script for a bound run with a known port")
	}
}

// TestPlatformMCPSeedScript_WritesResolvedSeed runs the generated script for
// real (bash, a stub `ip`) rather than asserting on its text — the host is
// resolved in-box from the default route, and that substitution is the part a
// string assertion cannot check.
func TestPlatformMCPSeedScript_WritesResolvedSeed(t *testing.T) {
	seedDir := t.TempDir()
	binDir := t.TempDir()
	stub := "#!/bin/sh\necho 'default via 10.9.8.1 dev eth0'\n"
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}

	script, ok := platformMCPSeedScript(seedDir, 8080, "default")
	if !ok {
		t.Fatal("no script")
	}
	cmd := exec.Command("bash", "-c", script) //nolint:gosec // test-only, script built by the code under test
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}

	raw, err := os.ReadFile(filepath.Join(seedDir, "platform_mcp.json"))
	if err != nil {
		t.Fatalf("platform_mcp.json not written: %v", err)
	}
	var got platformMCPSeed
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, raw)
	}
	if got.ServerURL != "http://10.9.8.1:8080" {
		t.Errorf("server_url = %q, want the default-route host", got.ServerURL)
	}
	if got.TokenFile != seedDir+"/token" {
		t.Errorf("token_file = %q, want %q", got.TokenFile, seedDir+"/token")
	}
	if got.Tools != "tracker_*" {
		t.Errorf("tools = %q, want tracker_* — the in-box agent must see the tracker tools only", got.Tools)
	}
	if got.Command != "env" || len(got.Args) != 2 || got.Args[0] != "CONTAINARIUM_MCP_ALLOW_INSECURE=true" || got.Args[1] != "mcp-server" {
		t.Errorf("command = %q %v, want env CONTAINARIUM_MCP_ALLOW_INSECURE=true mcp-server", got.Command, got.Args)
	}
}

// #2508: the seed's own command line must put the plaintext opt-in into the
// platform MCP's environment — the runtime hands that process nothing else of
// the kind, and the MCP client refuses http:// without it. Run the command
// exactly as the runtime would (command + args, a stub standing in for the
// real mcp-server) and read the variable back from inside it.
func TestPlatformMCPSeed_CommandCarriesThePlaintextOptInToTheProcess(t *testing.T) {
	seedDir := t.TempDir()
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte("#!/bin/sh\necho 'default via 10.9.8.1 dev eth0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Stand-in for the real mcp-server: report what the MCP client would see.
	stub := "#!/bin/sh\necho \"allow_insecure=$CONTAINARIUM_MCP_ALLOW_INSECURE\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "mcp-server"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script, ok := platformMCPSeedScript(seedDir, 8080, "default")
	if !ok {
		t.Fatal("no script")
	}
	env := append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	seed := exec.Command("bash", "-c", script) //nolint:gosec // test-only, script built by the code under test
	seed.Env = env
	if out, err := seed.CombinedOutput(); err != nil {
		t.Fatalf("seed script failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(seedDir, "platform_mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got platformMCPSeed
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(got.Command, got.Args...)             //nolint:gosec // test-only; the seed we just wrote
	run.Env = append(env, "CONTAINARIUM_MCP_ALLOW_INSECURE=") // the parent (the runtime) does not set it
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("seeded command failed: %v\n%s", err, out)
	}
	if string(out) != "allow_insecure=true\n" {
		t.Errorf("platform MCP process saw %q, want allow_insecure=true", out)
	}
}

// A box whose default route can't be resolved must not get a seed with an
// empty host (http://:8080) — that would mount a broken server silently.
func TestPlatformMCPSeedScript_NoHostWritesNothing(t *testing.T) {
	seedDir := t.TempDir()
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script, _ := platformMCPSeedScript(seedDir, 8080, "default")
	cmd := exec.Command("bash", "-c", script) //nolint:gosec // test-only
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script must not fail the whole seed when the host is unresolvable: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(seedDir, "platform_mcp.json")); !os.IsNotExist(err) {
		t.Errorf("platform_mcp.json written despite an unresolvable host (stat err = %v)", err)
	}
}

// seedWithoutIP runs script under bash with the seed's production preamble
// (`set -euo pipefail`; production runs the seed via `bash -c`), on a PATH that holds the helpers the script needs but no
// `ip` binary (#4199). Returns the combined output and the run error.
func seedWithoutIP(t *testing.T, script string) (string, error) {
	t.Helper()
	binDir := t.TempDir()
	for _, tool := range []string{"awk", "sed", "chmod", "mkdir"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not available: %v", tool, err)
		}
		if err := os.Symlink(p, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	// bash, not sh: dash has no pipefail, so the exit 127 of a missing `ip`
	// in the host-lookup pipeline would never surface and the test could not
	// pin the `|| true` guard.
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	pre := "set -euo pipefail\n"
	cmd := exec.Command(bash, "-c", pre+script+"\necho reached-end\n") //nolint:gosec // test-only
	cmd.Env = []string{"PATH=" + binDir}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// #4199: a box with no `ip` binary must behave like one whose default route
// cannot be resolved — nothing written, exit 0, rest of the seed carries on.
func TestSeedScripts_MissingIPIsFailOpen(t *testing.T) {
	seedDir := t.TempDir()
	mcp, ok := platformMCPSeedScript(seedDir, 8080, "default")
	if !ok {
		t.Fatal("no mcp script")
	}
	gw, err := gatewayEnvScript("anthropic", 8080, "tok", seedDir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := seedWithoutIP(t, gw+"\n"+mcp)
	if err != nil {
		t.Fatalf("seed must not fail without ip: %v\n%s", err, out)
	}
	if !strings.Contains(out, "reached-end") {
		t.Errorf("script stopped early:\n%s", out)
	}
	for _, f := range []string{"gateway.env", "platform_mcp.json"} {
		if _, err := os.Stat(filepath.Join(seedDir, f)); !os.IsNotExist(err) {
			t.Errorf("%s written without a resolvable host (stat err = %v)", f, err)
		}
	}
}

// set -e must still be live after the host lookup: a later failure in either
// seed script has to stop it. Both resolve the host with the same `|| true`
// assignment, so a `set +e` or a bare `;` added to one of them must be caught
// here.
func TestSeedScripts_HostLookupKeepsSetE(t *testing.T) {
	seedDir := t.TempDir()
	gw, err := gatewayEnvScript("anthropic", 8080, "tok", seedDir)
	if err != nil {
		t.Fatal(err)
	}
	mcp, ok := platformMCPSeedScript(seedDir, 8080, "default")
	if !ok {
		t.Fatal("no mcp script")
	}
	for _, tc := range []struct {
		name   string
		script string
	}{
		{name: "gateway env", script: gw},
		{name: "platform mcp", script: mcp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := seedWithoutIP(t, tc.script+"\nfalse\n")
			if err == nil || strings.Contains(out, "reached-end") {
				t.Fatalf("set -e was disabled by the host lookup (err=%v)\n%s", err, out)
			}
		})
	}
}

// A resolvable default route still yields both files.
func TestSeedScripts_ResolvableHostWritesBothFiles(t *testing.T) {
	seedDir := t.TempDir()
	binDir := t.TempDir()
	stub := "#!/bin/sh\necho 'default via 10.9.8.1 dev eth0'\n"
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	mcp, _ := platformMCPSeedScript(seedDir, 8080, "default")
	gw, err := gatewayEnvScript("anthropic", 8080, "tok", seedDir)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+gw+"\n"+mcp) //nolint:gosec // test-only
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	env, err := os.ReadFile(filepath.Join(seedDir, "gateway.env"))
	if err != nil || !strings.Contains(string(env), "http://10.9.8.1:8080/v1/model/anthropic") {
		t.Errorf("gateway.env = %q, err %v", env, err)
	}
	if _, err := os.Stat(filepath.Join(seedDir, "platform_mcp.json")); err != nil {
		t.Errorf("platform_mcp.json: %v", err)
	}
}
