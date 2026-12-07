package guardraildropin

import (
	"errors"
	"fmt"
	"io/fs"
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
	if inst.ensures() != 0 {
		t.Fatalf("a device was attached for a box with no tenant: %v", inst.devOps)
	}
}

func TestAnUnsafeTenantNameIsNotCoveredAndGetsNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "../../etc/x", incus.GuardrailHookOff)
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || inst.ensures() != 0 {
		t.Fatalf("unsafe tenant: %+v, device ops %v", got, inst.devOps)
	}
}

func TestAMissingHostSocketIsNotCovered(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	m.hostSocketOK = func(p string) error { return errors.New("no such file: " + p) }
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "/run/containarium-engines/acme.sock") {
		t.Fatalf("a missing tenant engine read as %+v", got)
	}
	// The device is attached anyway, to the tenant's own socket (#4066 N1): when
	// that engine starts, its boxes are served on the very next connection.
	if d := inst.proxies[testBox]; d.Connect != "/run/containarium-engines/acme.sock" {
		t.Fatalf("the device = %+v, want one to the tenant's own socket", d)
	}
}

// A socket path that cannot be trusted is never made a target.
func TestAnUntrustedHostSocketIsNotCoveredAndGetsNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	m.hostSocketOK = func(p string) error { return fmt.Errorf("%w: /run is writable by others", errUntrustedSocket) }
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage == covered || !strings.Contains(got.Detail, "cannot be trusted") {
		t.Fatalf("an untrusted socket path read as %+v", got)
	}
	if inst.ensures() != 0 {
		t.Fatalf("a device was attached to an untrusted path: %v", inst.devOps)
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

func TestPerBoxModeNeverAttachesButDisableRemovesAStrayDevice(t *testing.T) {
	m, _, inst := newTestManager(t, "Running", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	if inst.ensures() != 0 {
		t.Fatalf("per-box mode attached a device: %v", inst.devOps)
	}
	// A device an earlier run of the daemon, with the flag set, left in the box.
	inst.proxies = map[string]incus.ProxyDevice{testBox: {Listen: HostEngineBoxSocket, Connect: "/run/x/old.sock"}}
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if _, still := inst.proxies[testBox]; still {
		t.Fatal("switching the hook off left a device in the box because the flag is no longer set")
	}
}

// B2: with the tenant's engine absent the hook is still installed (it then
// denies every call, #3952); a box with no hook at all would be unguarded.
func TestAnEngineAbsentStillInstallsTheHook(t *testing.T) {
	m, box, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	m.hostSocketOK = func(string) error { return errors.New("connection refused") }
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage != engineDown || !strings.Contains(got.Detail, "connection refused") {
		t.Fatalf("an absent engine read as %+v", got)
	}
	if !box.has(DropInPath) || !box.has(HookBinaryPath) {
		t.Fatal("the hook was not installed while the engine was absent: the box would run with no hook at all")
	}
}

func TestAnEngineAbsentStillRepairsAndReportsTheHook(t *testing.T) {
	m, box, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	m.hostSocketOK = func(string) error { return errors.New("connection refused") }
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	delete(box.files, DropInPath)
	m.reconcile(testBox, false)
	m.reconcile(testBox, false)
	if !box.has(DropInPath) {
		t.Fatal("a deleted drop-in was not put back while the engine was absent")
	}
}

func TestTheEngineReturningIsCoveredOnTheFirstPass(t *testing.T) {
	m, _, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	up := false
	m.hostSocketOK = func(string) error {
		if up {
			return nil
		}
		return errors.New("connection refused")
	}
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	up = true
	m.reconcile(testBox, false)
	got, err := m.Coverage(testUser)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage != covered {
		t.Fatalf("with the engine back the box read %+v (not the tamper wording of a box that was never installed)", got)
	}
}

// A failed attach decides only the engine step: a box whose hook is tampered
// with keeps that more fundamental finding.
func TestAnEngineAbsentDoesNotHideATamperedHook(t *testing.T) {
	m, box, _ := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	m.hostSocketOK = func(string) error { return errors.New("connection refused") }
	box.files[DropInDir+"/other.json"] = []byte(`{"disableAllHooks": true}`)
	m.reconcile(testBox, false)
	got, _ := m.Coverage(testUser)
	if got.Coverage == engineDown || got.Coverage == covered {
		t.Fatalf("a tampered box with an absent engine read as %+v", got)
	}
}

// B1: a box that can no longer be attached to its own tenant's engine must not
// keep reaching the engine it was attached to before.
func TestAnUnattachableBoxIsDetachedFromItsOldEngine(t *testing.T) {
	cases := map[string]func(*incus.ContainerInfo, *Manager){
		"relabelled to a tenant with no engine": func(b *incus.ContainerInfo, m *Manager) {
			b.Tenant = "other"
			m.hostSocketOK = func(p string) error {
				if strings.HasSuffix(p, "/other.sock") {
					return errors.New("no such file")
				}
				return nil
			}
		},
		"label removed":      func(b *incus.ContainerInfo, _ *Manager) { b.Tenant = "" },
		"label made invalid": func(b *incus.ContainerInfo, _ *Manager) { b.Tenant = "../x" },
		"socket path stops being trusted": func(_ *incus.ContainerInfo, m *Manager) {
			m.hostSocketOK = func(string) error { return fmt.Errorf("%w: /run is writable by others", errUntrustedSocket) }
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m, box, inst := hostManager(t, "acme", incus.GuardrailHookOff)
			if _, err := m.SetEnabled(testUser, true); err != nil {
				t.Fatal(err)
			}
			if _, ok := inst.proxies[testBox]; !ok {
				t.Fatal("setup: no device attached")
			}
			box.files[HostEngineBoxSocket] = nil
			change(inst.boxes[testBox], m)
			m.reconcile(testBox, false)
			if d, still := inst.proxies[testBox]; still && strings.HasSuffix(d.Connect, "/acme.sock") {
				t.Fatalf("the box still reaches the engine it had before: %s", d.Connect)
			}
			if _, attached := inst.proxies[testBox]; !attached && box.has(HostEngineBoxSocket) {
				t.Fatal("the box was detached but its socket file was left in place")
			}
			if got, _ := m.Coverage(testUser); got.Coverage == covered {
				t.Fatalf("an unattachable box read as covered: %+v", got)
			}
		})
	}
}

// S2: switching the hook off while a pass attaches must leave no device.
func TestSwitchOffDuringAPassLeavesNoDevice(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOn)
	inst.onEnsure = func() { inst.boxes[testBox].GuardrailHook = incus.GuardrailHookOff }
	m.reconcile(testBox, true)
	if _, still := inst.proxies[testBox]; still {
		t.Fatalf("a device was left on a box whose hook was switched off mid-pass: %v", inst.devOps)
	}
}

// S6: a device that cannot be removed keeps the removal pending, and says so.
func TestAFailedDeviceRemovalKeepsTheRemovalPending(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	inst.rmDevErr = errors.New("incus said no")
	if _, err := m.SetEnabled(testUser, false); err == nil {
		t.Fatal("a failed device removal was reported as done")
	}
	if inst.sw(testBox) == incus.GuardrailHookOff {
		t.Fatal("the switch was cleared while the device is still attached")
	}
	inst.rmDevErr = nil
	m.reconcile(testBox, false)
	if _, still := inst.proxies[testBox]; still || inst.sw(testBox) != incus.GuardrailHookOff {
		t.Fatalf("the retry did not finish the removal: device %v, switch %q", inst.proxies[testBox], inst.sw(testBox))
	}
}

func TestOptionsValidateRefusesAnImpossibleCombination(t *testing.T) {
	for name, o := range map[string]Options{
		"bad template":     {EngineHostSocket: "relative/{tenant}.sock"},
		"unit as well":     {EngineHostSocket: hostTemplate, EngineUnit: "e.service"},
		"different addr":   {EngineHostSocket: hostTemplate, EngineAddr: "unix:///run/other.sock"},
		"loopback address": {EngineHostSocket: hostTemplate, EngineAddr: "127.0.0.1:9000"},
	} {
		if err := o.Validate(); err == nil {
			t.Errorf("%s: Validate accepted %+v", name, o)
		}
	}
	for name, o := range map[string]Options{"per box": {}, "shared": {EngineHostSocket: hostTemplate}, "per-box unit": operatorEngine} {
		if err := o.Validate(); err != nil {
			t.Errorf("%s: Validate refused %+v: %v", name, o, err)
		}
	}
}

// N1: the same tenant's engine being down is not a reason to detach its boxes.
// The device forwards to the tenant's own socket and the hook fails closed, so
// when the engine is back the boxes recover at once instead of on the next pass.
func TestAnEngineRestartDoesNotDetachTheTenantsBoxes(t *testing.T) {
	for name, down := range map[string]error{
		"nothing accepts connections": errors.New("connection refused"),
		"the socket is missing":       fmt.Errorf("lstat: %w", fs.ErrNotExist),
	} {
		t.Run(name, func(t *testing.T) {
			m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
			if _, err := m.SetEnabled(testUser, true); err != nil {
				t.Fatal(err)
			}
			want := inst.proxies[testBox]
			m.hostSocketOK = func(string) error { return down }
			m.reconcile(testBox, false)
			got, _ := m.Coverage(testUser)
			if got.Coverage == covered || !strings.Contains(got.Detail, down.Error()) {
				t.Fatalf("an engine that is down read as %+v", got)
			}
			if inst.proxies[testBox] != want {
				t.Fatalf("the device was changed while the same tenant's engine was down: %+v -> %+v", want, inst.proxies[testBox])
			}
			// The engine is back: covered on the very next pass, no re-attach needed.
			ensures := inst.ensures()
			m.hostSocketOK = func(string) error { return nil }
			m.reconcile(testBox, false)
			if got, _ := m.Coverage(testUser); got.Coverage != covered {
				t.Fatalf("with the engine back the box read %+v", got)
			}
			if inst.proxies[testBox] != want {
				t.Fatalf("the device after recovery = %+v, want %+v", inst.proxies[testBox], want)
			}
			_ = ensures
		})
	}
}

// A tenant's engine socket that is missing is still not attached to anything
// else: a box that used to reach another tenant's engine is moved off it.
func TestARelabelledBoxIsMovedOffItsOldEngineEvenIfTheNewOneIsDown(t *testing.T) {
	m, _, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	inst.boxes[testBox].Tenant = "other"
	m.hostSocketOK = func(p string) error { return fmt.Errorf("lstat %s: %w", p, fs.ErrNotExist) }
	m.reconcile(testBox, false)
	if d := inst.proxies[testBox]; strings.HasSuffix(d.Connect, "/acme.sock") {
		t.Fatalf("the box still reaches the old tenant's engine: %+v", d)
	}
}

// S3(b): a hook-off box that was left with an engine device loses it when the
// hook is switched off again.
func TestSwitchingOffAHookOffBoxRemovesALeftoverDevice(t *testing.T) {
	m, box, inst := hostManager(t, "acme", incus.GuardrailHookOff)
	inst.proxies = map[string]incus.ProxyDevice{testBox: {Listen: HostEngineBoxSocket, Connect: "/run/x/acme.sock"}}
	box.files[HostEngineBoxSocket] = nil
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if _, still := inst.proxies[testBox]; still || box.has(HostEngineBoxSocket) {
		t.Fatalf("a leftover device on a hook-off box survived switching it off: %v", inst.proxies)
	}
}
