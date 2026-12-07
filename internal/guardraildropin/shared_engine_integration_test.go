//go:build incus

package guardraildropin

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/testsupport/incusenv"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// Acceptance for the shared engine (#4065), on real boxes. Two boxes of two
// tenants; each tenant's engine runs once on the host (the mock engine of the
// client binary, on a unix socket) and reaches its box through the proxy
// device the manager attaches. The assertions are the ones that matter for
// isolation and honesty:
//   - a box is covered only when its own tenant's engine is on the host;
//   - the real hook, run as the box user, reaches its tenant's engine, and
//     is denied when that engine stops even though the other tenant's engine
//     is up (a box cannot use another tenant's engine);
//   - switching the hook off removes the device and the socket file.
func TestIntegrationIncus_GuardrailSharedTenantEngine(t *testing.T) {
	client := incusenv.Require(t)
	if err := client.InitializeInfrastructure(incus.DefaultNetworkConfig()); err != nil {
		t.Fatalf("the daemon's own infrastructure init failed: %v", err)
	}
	bin := buildStaticClientPath(t)

	// Short path: a unix socket path is limited to 108 bytes.
	dir, err := os.MkdirTemp("/tmp", "ge")
	if err != nil {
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

	// A tenant's engine on the host: the mock engine on its socket.
	startEngine := func(tenant string) *exec.Cmd {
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
	stopEngine := func(tenant string, cmd *exec.Cmd) {
		t.Helper()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = os.Remove(dir + "/" + tenant + ".sock")
	}

	m, err := newManager(client, client, Options{EngineHostSocket: template}, buildStaticClient(t))
	if err != nil {
		t.Fatal(err)
	}
	a, b := boxes[0], boxes[1]

	// Only tenant-a's engine is on the host.
	engineA := startEngine(a.tenant)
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
	if devs, err := client.GetRawInstanceDevices(b.name); err != nil || devs[EngineDeviceName] != nil {
		t.Fatalf("a device was attached for a tenant with no engine: %v, %v", devs[EngineDeviceName], err)
	}

	// The real hook, as the box user, the way the drop-in runs it. The mock
	// engine denies everything with its own reason, so "denied" cannot tell an
	// engine that answered from one that did not: the reason does.
	const mockAnswered = "the detection engine is the test mock"
	const engineGone = "not ready"
	hook := func(x box) string {
		out, _ := try(x, `printf '%s' '{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' | `+
			"runuser -u "+x.user+" -- env -i HOME=/home/"+x.user+" PATH=/usr/bin:/bin "+HookBinaryPath+
			" guardrail hook PreToolUse --engine unix://"+HostEngineBoxSocket+" --engine-wait=5s")
		return out
	}
	if out := hook(a); !strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-a's hook did not reach its engine: %s", out)
	}

	// Tenant-b's engine comes up: its box becomes covered on the next pass.
	engineB := startEngine(b.tenant)
	m.tick()
	if got, _ := m.Coverage(b.user); got.Coverage != covered {
		t.Fatalf("tenant-b's box with its engine up: %+v", got)
	}
	if out := hook(b); !strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-b's hook did not reach its engine: %s", out)
	}

	// Isolation: stop tenant-a's engine only. Tenant-b's engine is still up,
	// and tenant-a's box must find no engine rather than be served by it.
	stopEngine(a.tenant, engineA)
	if out := hook(a); strings.Contains(out, mockAnswered) || !strings.Contains(out, engineGone) {
		t.Fatalf("tenant-a's hook was served with only tenant-b's engine up: %s", out)
	}
	if out := hook(b); !strings.Contains(out, mockAnswered) {
		t.Fatalf("tenant-b's hook lost its own engine: %s", out)
	}
	stopEngine(b.tenant, engineB)

	// Switching off removes the device and the socket file.
	if got, err := m.SetEnabled(b.user, false); err != nil || got.Coverage != featureOff {
		t.Fatalf("disable: %+v, %v", got, err)
	}
	if devs, err := client.GetRawInstanceDevices(b.name); err != nil || devs[EngineDeviceName] != nil {
		t.Fatalf("the engine device is still attached after disable: %v, %v", devs[EngineDeviceName], err)
	}
	if _, code := try(b, "test -e "+HostEngineBoxSocket); code == 0 {
		t.Fatal("the box socket file is still there after disable")
	}
}
