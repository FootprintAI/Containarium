//go:build incus

package guardraildropin

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/testsupport/incusenv"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// fakeHookBinary stands in for the pinned binary: it answers the install's
// smoke test the way the real binary does with no engine configured (this
// file's tests configure none): `--help` prints the hook subcommand's usage,
// and the PreToolUse smoke run reads its event and answers with a deny
// decision (#3952), which the install now requires with no engine.
const fakeHookBinary = "#!/bin/sh\n" +
	"case \" $* \" in *\" --help \"*) echo 'Usage:'; echo '  containarium guardrail hook <event> [flags]'; exit 0;; esac\n" +
	"cat >/dev/null\n" +
	"echo '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"fake hook: no engine\"}}'\n"

// The unit tests run against a fake that models links and ownership. This
// runs the same install and check against a real box, where the shell
// scripts, `find -printf`, `runuser`, `timeout` and `mv -T` are the real
// ones, and asserts where root's writes land when the box user has placed
// links in the way (#3762).
func TestIntegrationIncus_GuardrailDropInInstallDoesNotFollowLinks(t *testing.T) {
	client := incusenv.Require(t)
	if err := client.InitializeInfrastructure(incus.DefaultNetworkConfig()); err != nil {
		t.Fatalf("the daemon's own infrastructure init failed: %v", err)
	}
	name := fmt.Sprintf("gdropin%d-container", os.Getpid())
	if err := client.CreateContainer(incus.ContainerConfig{Name: name, Image: incusenv.BoxImage()}); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	t.Cleanup(func() { incusenv.DeleteInstance(t, name) })
	if err := client.StartContainer(name); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	sh := func(script string) string {
		t.Helper()
		out, stderr, code, err := client.ExecWithExitCode(name, []string{"sh", "-c", script})
		if err != nil || code != 0 {
			t.Fatalf("in the box: %s\nexit %d, err %v\n%s%s", script, code, err, out, stderr)
		}
		return strings.TrimSpace(out)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if _, _, code, err := client.ExecWithExitCode(name, []string{"true"}); err == nil && code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the box never accepted an exec")
		}
		time.Sleep(2 * time.Second)
	}
	const user = "alice"
	sh("useradd -m " + user)

	c, err := newChecker(client, Options{EngineUnit: EngineNone, EngineAddr: EngineNone}.withDefaults(), bytesBinary([]byte(fakeHookBinary)))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := c.current()
	if err != nil {
		t.Fatal(err)
	}

	// A clean install: both files root-owned, and every file check passes.
	// No engine is configured here, so the check ends at the engine step
	// (#3952): NOT_CONFIGURED is what a box with intact files reports.
	if err := c.install(name, user); err != nil {
		t.Fatalf("install: %v", err)
	}
	if got := sh("stat -c '%U:%a' " + DropInPath + " " + HookBinaryPath); got != "root:644\nroot:755" {
		t.Fatalf("owner and mode of the installed files:\n%s", got)
	}
	if got := c.check(name, user, cur); got.Coverage != notConfigured || got.ClientInstalled {
		t.Fatalf("after a clean install: %+v", got)
	}

	// A link at each file's own path is replaced, not followed.
	sh("rm -f " + DropInPath + " " + HookBinaryPath + " && ln -s /tmp/redirected-dropin " + DropInPath + " && ln -s /tmp/redirected-binary " + HookBinaryPath)
	if got := c.check(name, user, cur); got.Coverage != tamperedC {
		t.Fatalf("links at the file paths: %+v", got)
	}
	if err := c.install(name, user); err != nil {
		t.Fatalf("install over links: %v", err)
	}
	if got := sh("ls /tmp/redirected-dropin /tmp/redirected-binary 2>/dev/null | wc -l"); got != "0" {
		t.Fatal("a root write followed the box user's link")
	}
	if got := sh("stat -c %F " + DropInPath + " " + HookBinaryPath); got != "regular file\nregular file" {
		t.Fatalf("after install over links:\n%s", got)
	}

	// A managed file whose name holds a newline is still seen, and a FIFO
	// is reported without being opened (opening it would never return).
	sh(`printf '{"disableAllHooks": true}' > "` + DropInDir + `/a
b.json"`)
	if got := c.check(name, user, cur); got.Coverage != tamperedC || !strings.Contains(got.Detail, "disableAllHooks") {
		t.Fatalf("newline in a managed file name: %+v", got)
	}
	sh(`rm -f "` + DropInDir + `/a
b.json" && mkfifo ` + DropInDir + `/pipe.json`)
	if got := c.check(name, user, cur); got.Coverage != tamperedC || !strings.Contains(got.Detail, "cannot be checked") {
		t.Fatalf("a FIFO as a managed file: %+v", got)
	}
	sh("rm -f " + DropInDir + "/pipe.json")

	// A directory replaced by a link is refused, and nothing lands behind it.
	sh("rm -rf " + HookBinaryDir + " && mkdir /tmp/elsewhere && ln -s /tmp/elsewhere " + HookBinaryDir)
	if err := c.install(name, user); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("install into a linked directory: err = %v", err)
	}
	if got := sh("ls -A /tmp/elsewhere | wc -l"); got != "0" {
		t.Fatal("a root write landed behind the linked directory")
	}

	// Removal, the break-glass, works from that state too.
	if err := c.remove(name); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if got := sh("ls " + DropInPath + " 2>/dev/null | wc -l"); got != "0" {
		t.Fatal("the drop-in survived removal")
	}
}

// buildStaticClient builds the real client binary, statically linked, the
// way the released one is. The daemon installs it as the hook binary (it
// installs no engine unit, #3952); the install's smoke test runs
// `guardrail hook --help` and, with no engine, needs its PreToolUse run to
// answer with a deny decision.
func buildStaticClient(t *testing.T) openBinary {
	t.Helper()
	out := buildStaticClientPath(t)
	return func() (io.ReadSeekCloser, error) { return openHookBinary(out) }
}

// buildStaticClientPath is buildStaticClient's file: the same binary also runs
// on the host, as the mock engine (`guardrail engine serve --mock`).
func buildStaticClientPath(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "containarium")
	build := exec.Command("go", "build", "-tags", "containarium_client", "-o", out, "github.com/footprintai/containarium/cmd/containarium")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the client binary: %v\n%s", err, b)
	}
	return out
}

// Acceptance for #3952 on a real box with real systemd. A box that a
// daemon from #3767 up to #3952 left with the built-in engine unit (planted
// here: a unit under that name, running, enabled, and the old install
// record) is brought to the fail-closed default: the drop-in stays, names
// no engine, and a hook run as the box user denies; the retired unit is
// stopped, disabled and removed; coverage is NOT_CONFIGURED, never
// COVERED, and the periodic check does not reinstall. Disable still
// removes everything.
func TestIntegrationIncus_GuardrailNoEngineFailsClosed(t *testing.T) {
	client := incusenv.Require(t)
	if err := client.InitializeInfrastructure(incus.DefaultNetworkConfig()); err != nil {
		t.Fatalf("the daemon's own infrastructure init failed: %v", err)
	}
	user := fmt.Sprintf("gengine%d", os.Getpid())
	name := containerName(user)
	if err := client.CreateContainer(incus.ContainerConfig{Name: name, Image: incusenv.BoxImage()}); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	t.Cleanup(func() { incusenv.DeleteInstance(t, name) })
	if err := client.StartContainer(name); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	try := func(script string) (string, int) {
		t.Helper()
		out, stderr, code, err := client.ExecWithExitCode(name, []string{"sh", "-c", script})
		if err != nil {
			t.Fatalf("in the box: %s\nerr %v\n%s%s", script, err, out, stderr)
		}
		return strings.TrimSpace(out + stderr), code
	}
	sh := func(script string) string {
		t.Helper()
		out, code := try(script)
		if code != 0 {
			t.Fatalf("in the box: %s\nexit %d\n%s", script, code, out)
		}
		return out
	}
	// systemd must be up before a unit can be started.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if out, _, _, err := client.ExecWithExitCode(name, []string{"systemctl", "is-system-running"}); err == nil {
			if s := strings.TrimSpace(out); s == "running" || s == "degraded" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("systemd in the box never finished starting")
		}
		time.Sleep(2 * time.Second)
	}
	sh("useradd -m " + user)

	// The state an earlier daemon left: the retired unit, running and
	// enabled, and an install record that carries a unit hash.
	sh("printf '[Unit]\\nDescription=retired engine stand-in\\n[Service]\\nExecStart=/bin/sleep infinity\\n[Install]\\nWantedBy=multi-user.target\\n' > " + legacyEngineUnitPath +
		" && systemctl daemon-reload && systemctl enable --now " + legacyEngineUnit)
	if out := sh("systemctl is-active " + legacyEngineUnit); out != "active" {
		t.Fatalf("the planted unit did not start: %s", out)
	}
	if err := client.SetConfig(name, incus.GuardrailHookInstalledKey, "oldbinary:olddropin:oldunit"); err != nil {
		t.Fatal(err)
	}

	m, err := newManager(client, client, Options{EngineUnit: legacyEngineBuiltin}, buildStaticClient(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.SetEnabled(user, true)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got.Coverage != notConfigured {
		t.Fatalf("after enable with no engine: %+v", got)
	}
	if out, _ := try("systemctl is-active " + legacyEngineUnit); out == "active" {
		t.Fatal("the retired unit is still running")
	}
	if out, _ := try("systemctl is-enabled " + legacyEngineUnit); out == "enabled" {
		t.Fatal("the retired unit is still enabled")
	}
	if _, code := try("test -e " + legacyEngineUnitPath); code == 0 {
		t.Fatal("the retired unit file is still there")
	}
	if out := sh("cat " + DropInPath); strings.Contains(out, "--engine") {
		t.Fatalf("the drop-in names an engine:\n%s", out)
	}

	// A hook run as the box user, the way the drop-in runs it: with no
	// engine the call is denied, and says why.
	hook := `printf '%s' '{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' | ` +
		"runuser -u " + user + " -- env -i HOME=/home/" + user + " PATH=/usr/bin:/bin " + HookBinaryPath + " guardrail hook PreToolUse"
	if out := sh(hook); !strings.Contains(out, `"deny"`) || !strings.Contains(out, "not configured") {
		t.Fatalf("with no engine the hook should deny as not configured: %s", out)
	}

	// The periodic check reports the same, and reinstalls nothing.
	before := sh("stat -c %Y.%i " + DropInPath + " " + HookBinaryPath)
	m.tick()
	m.tick()
	if got, _ := m.Coverage(user); got.Coverage != notConfigured {
		t.Fatalf("after the periodic check: %+v", got)
	}
	if after := sh("stat -c %Y.%i " + DropInPath + " " + HookBinaryPath); after != before {
		t.Fatalf("the periodic check rewrote the install: %s -> %s", before, after)
	}

	if got, err = m.SetEnabled(user, false); err != nil || got.Coverage != featureOff {
		t.Fatalf("disable: %+v, %v", got, err)
	}
	if out := sh("ls " + DropInPath + " " + HookBinaryDir + " " + legacyEngineUnitPath + " 2>/dev/null | wc -l"); out != "0" {
		t.Fatal("something of the install survived disable")
	}
}
