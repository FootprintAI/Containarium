package guardraildropin

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// A tenant's engine runs once on the host (#4065) and each of the tenant's
// boxes reaches it through its own proxy socket. These drive the manager with
// the host socket template set, over the same fakes as the per-box tests.

const hostTemplate = "/run/containarium-engines/{tenant}.sock"

func hostSocketOptions() Options {
	return Options{EngineHostSocket: hostTemplate}
}

// hostManager is a manager in shared-engine mode over one running box that
// belongs to tenant. The host socket exists unless the test says otherwise.
func hostManager(t *testing.T, tenant string, sw incus.GuardrailHookSwitch) (*Manager, *fakeBox, *fakeInstances) {
	t.Helper()
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{
		testBox: {Name: testBox, State: "Running", GuardrailHook: sw, Tenant: tenant},
	}}
	m, err := newManager(inst, box, hostSocketOptions(), bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.hostSocketOK = func(string) error { return nil }
	return m, box, inst
}

func TestTenantEngineSocket(t *testing.T) {
	ok := []struct{ tenant, want string }{
		{"acme", "/run/containarium-engines/acme.sock"},
		{"8d8206c6-4d86-4406-a883-d9bb2a4b2c5f", "/run/containarium-engines/8d8206c6-4d86-4406-a883-d9bb2a4b2c5f.sock"},
		{"team_1.prod", "/run/containarium-engines/team_1.prod.sock"},
	}
	for _, c := range ok {
		got, err := tenantEngineSocket(hostTemplate, c.tenant)
		if err != nil || got != c.want {
			t.Errorf("tenant %q: got %q, %v; want %q", c.tenant, got, err, c.want)
		}
	}
	// A tenant name becomes part of a host path: nothing that could leave the
	// directory, hide as a dotfile or be empty may pass.
	for _, bad := range []string{"", ".", "..", "../x", "a/b", "a b", ".hidden", "a\x00b", "a/../b", strings.Repeat("x", 65), "ünï"} {
		if got, err := tenantEngineSocket(hostTemplate, bad); err == nil {
			t.Errorf("tenant %q accepted as %q", bad, got)
		}
	}
}

func TestEngineHostSocketTemplateIsValidated(t *testing.T) {
	for _, bad := range []string{"", "relative/{tenant}.sock", "/run/engines/engine.sock", "/run/{tenant}/{tenant}.sock", "/run/../etc/{tenant}.sock"} {
		if _, err := tenantEngineSocket(bad, "acme"); err == nil {
			t.Errorf("template %q accepted", bad)
		}
	}
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{}}
	for name, o := range map[string]Options{
		"bad template":     {EngineHostSocket: "relative/{tenant}.sock"},
		"a unit as well":   {EngineHostSocket: hostTemplate, EngineUnit: "e.service"},
		"a different addr": {EngineHostSocket: hostTemplate, EngineAddr: "unix:///run/other.sock"},
		"a loopback addr":  {EngineHostSocket: hostTemplate, EngineAddr: "127.0.0.1:9000"},
	} {
		if _, err := newManager(inst, box, o, bytesBinary(testBinary)); err == nil {
			t.Errorf("%s: newManager accepted %+v", name, o)
		}
	}
	// The client must be able to attach devices.
	if _, err := newManager(noDevices{inst}, box, hostSocketOptions(), bytesBinary(testBinary)); err == nil {
		t.Error("newManager accepted an Incus client with no device support")
	}
}

// noDevices is an Instances that cannot attach devices.
type noDevices struct{ Instances }

func TestEnableAttachesTheTenantsEngineAndCovers(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.Coverage != covered {
		t.Fatalf("after enable: %+v", got)
	}
	want := incus.ProxyDevice{Listen: HostEngineBoxSocket, Connect: "/run/containarium-engines/acme.sock"}
	if inst.proxies[testBox] != want {
		t.Fatalf("proxy device = %+v, want %+v", inst.proxies[testBox], want)
	}
}

func TestTheDropInPointsTheHookAtTheBoxSocket(t *testing.T) {
	m, box, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(box.files[DropInPath]), "unix://"+HostEngineBoxSocket) {
		t.Fatalf("drop-in does not pass --engine unix://%s:\n%s", HostEngineBoxSocket, box.files[DropInPath])
	}
}

func TestABoxWithoutATenantIsNotCoveredAndGetsNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "", incus.GuardrailHookOff)
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "tenant") {
		t.Fatalf("a box with no tenant read as %+v", got)
	}
	if len(inst.devOps) != 0 {
		t.Fatalf("a device was touched for a box with no tenant: %v", inst.devOps)
	}
}

func TestAnUnsafeTenantNameIsNotCoveredAndGetsNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "../../etc/x", incus.GuardrailHookOff)
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || len(inst.devOps) != 0 {
		t.Fatalf("unsafe tenant: %+v, device ops %v", got, inst.devOps)
	}
}

func TestAMissingHostSocketIsNotCoveredAndGetsNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	m.hostSocketOK = func(p string) error { return errors.New("no such file: " + p) }
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "/run/containarium-engines/acme.sock") {
		t.Fatalf("a missing tenant engine read as %+v", got)
	}
	if len(inst.devOps) != 0 {
		t.Fatalf("a device was attached to a socket that is not there: %v", inst.devOps)
	}
}

func TestADeviceFailureIsNotCovered(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	inst.devErr = errors.New("incus said no")
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "incus said no") {
		t.Fatalf("a failed device read as %+v", got)
	}
}

func TestEachTickReassertsTheDevice(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOn)
	m.reconcile(testBox, true)
	m.reconcile(testBox, false)
	m.reconcile(testBox, false)
	n := 0
	for _, op := range inst.devOps {
		if op == "ensure "+testBox+" "+EngineDeviceName {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("device ensured %d times over 3 passes, want 3 (a removed device must come back): %v", n, inst.devOps)
	}
}

func TestDisableRemovesTheDevice(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if _, still := inst.proxies[testBox]; still {
		t.Fatal("the engine device is still attached after the hook was switched off")
	}
}

// Incus leaves the listening socket file behind when a proxy device goes
// (found on a real host, #4065), and a stale socket reads as a socket.
func TestDisableRemovesTheStaleSocketFile(t *testing.T) {
	m, box, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	box.files[HostEngineBoxSocket] = nil // what Incus leaves after the device is removed
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if box.has(HostEngineBoxSocket) {
		t.Fatal("the box socket file is still there after the hook was switched off")
	}
}

func TestPerBoxModeNeverTouchesDevices(t *testing.T) {
	m, _, inst := newTestManager(t, "Running", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if len(inst.devOps) != 0 {
		t.Fatalf("per-box mode touched devices: %v", inst.devOps)
	}
}
