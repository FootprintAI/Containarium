//go:build incus

package guardraildropin

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/testsupport/incusenv"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// Acceptance for the shared engine (#4065), on real boxes. Two boxes of two
// tenants; each tenant's engine runs once on the host and reaches its box
// through the proxy device the manager attaches. Tenant A's engine is the mock
// engine of the client binary, so the real hook can be run end to end; tenant
// B's is a one-line listener that names itself, so which engine a box reached
// is read from what answered, not inferred from the order things were stopped.
// The assertions are the ones that matter for isolation and honesty:
//   - the hook is installed whether or not the tenant's engine is up, and a box
//     is covered only when its own tenant's engine is reachable on the host;
//   - the real hook, run as the box user, reaches its tenant's engine, and a
//     box whose engine stops reaches nothing even though the other tenant's
//     engine is up (a box cannot use another tenant's engine);
//   - an engine killed without removing its socket file is not covered;
//   - repeated passes do not re-plug the device;
//   - switching the hook off removes the device and the socket file.
func TestIntegrationIncus_GuardrailSharedTenantEngine(t *testing.T) {
	client := incusenv.Require(t)
	if err := client.InitializeInfrastructure(incus.DefaultNetworkConfig()); err != nil {
		t.Fatalf("the daemon's own infrastructure init failed: %v", err)
	}
	bin := buildStaticClientPath(t)

	// The host socket directory must pass the daemon's trust check: root-owned
	// and not writable by others, on a path with no writable or linked
	// directory. /run qualifies; /tmp does not. The path is short, a unix
	// socket path being limited to 108 bytes.
	dir, err := os.MkdirTemp("/run", "ge")
	if err != nil {
		t.Fatalf("cannot create a root-owned directory under /run (%v): the lane runs as root and this test must not be skipped", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	template := dir + "/{tenant}.sock"

	type box struct{ user, name, tenant string }
	boxes := make([]box, 2)
	for i, tenant := range []string{"tenant-a", "tenant-b"} {
		user := fmt.Sprintf("gshare%d%c", os.Getpid(), 'a'+i)
		boxes[i] = box{user: user, name: containerName(user), tenant: tenant}
	}
	for _, b := range boxes {
		if err := client.CreateContainer(incus.ContainerConfig{Name: b.name, Image: incusenv.BoxImage()}); err != nil {
			t.Fatalf("create %s: %v", b.name, err)
		}
		name := b.name
		t.Cleanup(func() { incusenv.DeleteInstance(t, name) })
		if err := client.StartContainer(b.name); err != nil {
			t.Fatalf("start %s: %v", b.name, err)
		}
		if err := client.SetConfig(b.name, incus.TenantLabelKey, b.tenant); err != nil {
			t.Fatal(err)
		}
	}
	try := func(b box, script string) (string, int) {
		t.Helper()
		out, stderr, code, err := client.ExecWithExitCode(b.name, []string{"sh", "-c", script})
		if err != nil {
			t.Fatalf("in %s: %s\nerr %v\n%s%s", b.name, script, err, out, stderr)
		}
		return strings.TrimSpace(out + stderr), code
	}
	for _, b := range boxes {
		deadline := time.Now().Add(3 * time.Minute)
		for {
			if out, _, _, err := client.ExecWithExitCode(b.name, []string{"systemctl", "is-system-running"}); err == nil {
				if s := strings.TrimSpace(out); s == "running" || s == "degraded" {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("systemd in %s never finished starting", b.name)
			}
			time.Sleep(2 * time.Second)
		}
		if out, code := try(b, "useradd -m "+b.user); code != 0 {
			t.Fatalf("useradd in %s: %s", b.name, out)
		}
	}

	// Tenant A's engine on the host: the mock engine on its socket. Killed
	// with SIGKILL it leaves its socket file behind, as a crashed JVM would.
	startMock := func(tenant string) *exec.Cmd {
		t.Helper()
		sock := dir + "/" + tenant + ".sock"
		cmd := exec.Command(bin, "guardrail", "engine", "serve", "--mock", "--listen", "unix://"+sock)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start the %s engine: %v", tenant, err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if hostSocketOK(sock) == nil {
				return cmd
			}
		}
		t.Fatalf("the %s engine never opened %s", tenant, sock)
		return nil
	}
	// Tenant B's engine: a listener that names itself and hangs up.
	startNamed := func(tenant string) net.Listener {
		t.Helper()
		l, err := net.Listen("unix", dir+"/"+tenant+".sock")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("engine-" + tenant + "\n"))
				_ = c.Close()
			}
		}()
		return l
	}

	m, err := newManager(client, client, Options{EngineHostSocket: template}, buildStaticClient(t))
	if err != nil {
		t.Fatal(err)
	}
	a, b := boxes[0], boxes[1]

	// What a box's own socket says, read as an unprivileged user: the engine's
	// name, or "none". It is the direct answer to "which engine did this box reach".
	if err := client.WriteFile(a.name, "/tmp/read-engine.py", []byte(readEngineScript), "0755"); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteFile(b.name, "/tmp/read-engine.py", []byte(readEngineScript), "0755"); err != nil {
		t.Fatal(err)
	}
	if _, code := try(a, "command -v python3 >/dev/null"); code != 0 {
		t.Fatal("python3 is not in the box image: the which-engine-answered reads need it, and the isolation assertions must not be dropped silently")
	}
	const canRead = true
	whoAnswers := func(x box) string {
		t.Helper()
		out, _ := try(x, "runuser -u "+x.user+" -- python3 /tmp/read-engine.py")
		return out
	}

	// Only tenant A's engine is on the host.
	engineA := startMock(a.tenant)
	if got, err := m.SetEnabled(a.user, true); err != nil || got.Coverage != covered {
		t.Fatalf("tenant-a's box with its engine on the host: %+v, %v", got, err)
	}
	got, err := m.SetEnabled(b.user, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "tenant-b.sock") {
		t.Fatalf("tenant-b's box with no engine of its own on the host must not be covered: %+v", got)
	}
	// The hook is installed anyway: with no engine it denies every call, the
	// safe state; a box with no hook at all would run unguarded.
	if _, code := try(b, "test -e "+DropInPath+" && test -e "+HookBinaryPath); code != 0 {
		t.Fatal("the hook was not installed in tenant-b's box while its engine is absent")
	}
	// Its engine being absent (#4066 N1) is not a reason to leave the box
	// unattached: the device forwards to the tenant's OWN socket, so the box is
	// served as soon as that engine is up. What must never happen is a box
	// attached to another tenant's socket.
	devs, err := client.GetRawInstanceDevices(b.name)
	if err != nil {
		t.Fatal(err)
	}
	if dev := devs[EngineDeviceName]; dev != nil && dev["connect"] != "unix:"+dir+"/"+b.tenant+".sock" {
		t.Fatalf("tenant-b's box is attached to %q, not to its own tenant's socket", dev["connect"])
	}

	// The real hook, as the box user, the way the drop-in runs it. The mock
	// engine denies everything with its own reason, so "denied" cannot tell an
	// engine that answered from one that did not: the reason does.
	const mockAnswered = "the detection engine is the test mock"
	hook := func(x box) string {
		out, _ := try(x, `printf '%s' '{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' | `+
			"runuser -u "+x.user+" -- env -i HOME=/home/"+x.user+" PATH=/usr/bin:/bin "+HookBinaryPath+
			" guardrail hook PreToolUse --engine unix://"+HostEngineBoxSocket+" --engine-wait=5s")
		return out
	}
	if out := hook(a); !strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-a's hook did not reach its engine: %s", out)
	}

	// Tenant B's engine comes up: its box becomes covered on the next pass,
	// as covered, not as a box whose hook was found missing.
	named := startNamed(b.tenant)
	m.tick()
	if got, _ := m.Coverage(b.user); got.Coverage != covered {
		t.Fatalf("tenant-b's box with its engine up: %+v", got)
	}
	if canRead {
		if got := whoAnswers(b); !strings.Contains(got, "engine-tenant-b") {
			t.Fatalf("tenant-b's box did not reach tenant-b's engine: %q", got)
		}
		if got := whoAnswers(a); strings.Contains(got, "engine-tenant-b") {
			t.Fatalf("tenant-a's box reached tenant-b's engine: %q", got)
		}
	}

	// Passes that change nothing change nothing: the device is not re-plugged
	// (a re-plug would make a new socket, and drop connections).
	inode := func(x box) string {
		out, _ := try(x, "stat -c %i "+HostEngineBoxSocket)
		return out
	}
	before := inode(a)
	m.tick()
	m.tick()
	if after := inode(a); before == "" || after != before {
		t.Fatalf("the box socket was re-created by passes that changed nothing: %q -> %q", before, after)
	}

	// An engine killed without removing its socket file is not covered, and
	// its box reaches nothing, though tenant B's engine is still up.
	_ = engineA.Process.Kill()
	_, _ = engineA.Process.Wait()
	if _, err := os.Lstat(dir + "/" + a.tenant + ".sock"); err != nil {
		t.Fatalf("setup: the killed engine's socket file should still be there: %v", err)
	}
	m.tick()
	if got, _ := m.Coverage(a.user); got.Coverage == covered {
		t.Fatalf("tenant-a's box was covered with its engine dead and only its socket file left: %+v", got)
	}
	if out := hook(a); strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-a's hook was served after its engine was killed: %s", out)
	}
	if canRead {
		if got := whoAnswers(a); strings.Contains(got, "engine-tenant-b") {
			t.Fatalf("tenant-a's box reached tenant-b's engine once its own was gone: %q", got)
		}
		if got := whoAnswers(b); !strings.Contains(got, "engine-tenant-b") {
			t.Fatalf("tenant-b's box lost its own engine: %q", got)
		}
	}
	_ = named

	// N1: the same tenant's engine coming back is covered on the very next
	// pass and its box socket is the one it always had: the device was never
	// detached for an engine that was merely down.
	deviceKept := inode(a)
	if deviceKept == "" {
		t.Fatal("tenant-a's box lost its socket while its engine was down")
	}
	if err := os.Remove(dir + "/" + a.tenant + ".sock"); err != nil { // what a supervisor does before it restarts the engine
		t.Fatal(err)
	}
	startMock(a.tenant)
	m.tick()
	if got, _ := m.Coverage(a.user); got.Coverage != covered {
		t.Fatalf("tenant-a's box with its engine back: %+v", got)
	}
	if out := hook(a); !strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-a's hook did not reach its restarted engine: %s", out)
	}
	if after := inode(a); after != deviceKept {
		t.Fatalf("an engine restart re-created the box socket: %q -> %q", deviceKept, after)
	}

	// Switching off removes the device and the socket file.
	for _, x := range boxes {
		if got, err := m.SetEnabled(x.user, false); err != nil || got.Coverage != featureOff {
			t.Fatalf("disable %s: %+v, %v", x.name, got, err)
		}
		if devs, err := client.GetRawInstanceDevices(x.name); err != nil || devs[EngineDeviceName] != nil {
			t.Fatalf("the engine device is still attached to %s after disable: %v, %v", x.name, devs[EngineDeviceName], err)
		}
		if _, code := try(x, "test -e "+HostEngineBoxSocket); code == 0 {
			t.Fatalf("the box socket file is still in %s after disable", x.name)
		}
	}
}

// readEngineScript connects to the box's engine socket and prints what the
// engine says first, or "none".
const readEngineScript = `import socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
try:
    s.connect("` + HostEngineBoxSocket + `")
    print(s.recv(64).decode(errors="replace").strip() or "none")
except Exception:
    print("none")
`
