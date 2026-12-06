package guardraildropin

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const notConfigured = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED

// legacyEngineAddr is the address daemons from #3767 up to #3952 passed to
// the hook for the built-in engine they installed.
const legacyEngineAddr = "unix:///run/containarium-guardrail-reference/engine.sock"

// The daemon installs no engine (#3952). With no flags, and with the
// retired "builtin", nothing names an engine: the drop-in passes no
// --engine, so the hook has none and denies every call.
func TestEngineDefaultsAreNotConfigured(t *testing.T) {
	for _, o := range []Options{{}, {EngineUnit: legacyEngineBuiltin}, {EngineUnit: EngineNone, EngineAddr: EngineNone}} {
		d := o.withDefaults()
		if d.EngineUnit != "" || d.EngineAddr != "" {
			t.Errorf("%+v: engine = %q, %q; want none", o, d.EngineUnit, d.EngineAddr)
		}
		c, err := newChecker(newFakeBox(), d, bytesBinary(testBinary))
		if err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		if strings.Contains(string(c.dropIn), "--engine") {
			t.Errorf("%+v: the drop-in names an engine:\n%s", o, c.dropIn)
		}
	}
}

func TestEngineFlagCombinations(t *testing.T) {
	if _, err := newChecker(newFakeBox(), Options{EngineUnit: legacyEngineUnit}.withDefaults(), bytesBinary(testBinary)); err == nil {
		t.Error("the retired built-in unit's name accepted as an operator's unit")
	}
	for name, o := range map[string]Options{
		"operator unit, default address":   {EngineUnit: operatorUnit},
		"operator unit, operator address":  {EngineUnit: operatorUnit, EngineAddr: "/run/x/engine.sock"},
		"no unit, a loopback address":      {EngineAddr: "127.0.0.1:9091"},
		"no unit, no address":              {EngineUnit: EngineNone, EngineAddr: EngineNone},
		"operator unit, address none":      {EngineUnit: operatorUnit, EngineAddr: EngineNone},
		"retired builtin, its old address": {EngineUnit: legacyEngineBuiltin, EngineAddr: legacyEngineAddr},
	} {
		if _, err := newChecker(newFakeBox(), o.withDefaults(), bytesBinary(testBinary)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// With no engine the check never says COVERED, and there is nothing for
// the daemon to repair: the periodic check must not reinstall on every
// tick (#3952).
func TestNoEngineIsNeverCoveredAndNotRepaired(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOff}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage != notConfigured || !strings.Contains(got.Detail, "not configured") {
		t.Fatalf("after enable with no engine: %+v", got)
	}
	if !box.has(DropInPath) || !box.has(HookBinaryPath) {
		t.Fatal("with no engine the drop-in must still be installed, so its hooks deny")
	}
	r := m.checker.check(testBox, testUser, mustCurrent(t, m.checker))
	if r.repair || r.stale {
		t.Fatalf("not configured is marked for repair: %+v", r)
	}
	box.log, inst.writes = nil, nil
	m.tick()
	m.tick()
	if w := append(box.logged("write "), box.logged("mv ")...); len(w) != 0 || len(inst.writes) != 0 {
		t.Fatalf("the periodic check reinstalled: %v %v", w, inst.writes)
	}
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured {
		t.Fatalf("after ticks: %+v", got)
	}
}

// legacyBox is a box as a daemon from #3767 up to #3952 left it, with the
// built-in engine: its drop-in, its unit (running), and an install record
// that carries the unit's hash.
func legacyBox(t *testing.T) (*fakeBox, *fakeInstances) {
	t.Helper()
	oldDropIn, err := Render(DefaultHookTimeout, legacyEngineAddr, false)
	if err != nil {
		t.Fatal(err)
	}
	box := newFakeBox()
	box.files[HookBinaryPath] = testBinary
	box.files[DropInPath] = oldDropIn
	box.files[legacyEngineUnitPath] = []byte("[Service]\nExecStart=" + HookBinaryPath + " guardrail engine serve --listen " + legacyEngineAddr + "\n")
	box.dirs[HookBinaryDir], box.dirs[DropInDir], box.dirs[ManagedSettingsDir] = true, true, true
	box.legacyRunning = true
	rec := installed{binary: sha256Hex(testBinary), dropIn: sha256Hex(oldDropIn), unit: sha256Hex(box.files[legacyEngineUnitPath])}
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}},
		config: map[string]string{testBox: rec.String()}}
	return box, inst
}

// Upgrade (#3951 default, fail closed): a box that had the built-in engine
// keeps a drop-in, now naming no engine, so its hooks deny; the stale unit
// is stopped and removed; the box reports not configured, never COVERED;
// and the next check does not reinstall.
func TestUpgradeFromTheBuiltinEngineFailsClosed(t *testing.T) {
	for _, opts := range []Options{{}, {EngineUnit: legacyEngineBuiltin}} {
		box, inst := legacyBox(t)
		m, err := newManager(inst, box, opts, bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		m.checker.clock = func() time.Time { return testNow }
		m.tick()
		got, _ := m.Coverage(testUser)
		if got.Coverage != notConfigured {
			t.Fatalf("%+v: after the upgrade: %+v", opts, got)
		}
		if string(box.files[DropInPath]) != string(m.checker.dropIn) || strings.Contains(string(box.files[DropInPath]), "--engine") {
			t.Fatalf("%+v: the drop-in was not replaced by one naming no engine:\n%s", opts, box.files[DropInPath])
		}
		if box.has(legacyEngineUnitPath) || box.legacyRunning {
			t.Fatalf("%+v: the retired engine unit is still there or running", opts)
		}
		if rec := parseInstalled(inst.config[testBox]); rec.unit != "" || rec != mustCurrent(t, m.checker) {
			t.Fatalf("%+v: install record %q", opts, inst.config[testBox])
		}
		box.log, inst.writes = nil, nil
		m.tick()
		if len(box.logged("write ")) != 0 || len(box.logged("remove-engine")) != 0 || len(inst.writes) != 0 {
			t.Fatalf("%+v: the second check reinstalled: %v %v", opts, box.log, inst.writes)
		}
	}
}

// A retired unit that cannot be removed does not cost the box its drop-in,
// and the retry is bounded: only the removal is tried again (no reinstall,
// no drop-in write), after one check interval, then twice as long each
// time; the failure is logged once while the error stays the same. Once
// the removal works the note is cleared and a check writes nothing.
func TestRetiredUnitRemovalIsBoundedAndBacksOff(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	box, inst := legacyBox(t)
	box.removeLegacyFails = true
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	m.checker.clock = func() time.Time { return now }
	m.tick()
	if string(box.files[DropInPath]) != string(m.checker.dropIn) {
		t.Fatal("the drop-in was not kept")
	}
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured || !strings.Contains(got.Detail, "retired") {
		t.Fatalf("got %+v", got)
	}
	attempts := func() int { return len(box.logged("remove-engine")) }
	quiet := func(when string) {
		t.Helper()
		if len(box.logged("write ")) != 0 || len(box.logged("mv ")) != 0 || len(inst.writes) != 0 {
			t.Fatalf("%s: a reinstall ran: %v %v", when, box.log, inst.writes)
		}
	}

	box.log, inst.writes = nil, nil
	m.tick()
	if attempts() != 0 {
		t.Fatal("tried again before the backoff ran out")
	}
	quiet("inside the backoff")

	now = now.Add(m.interval)
	m.tick()
	if attempts() != 1 {
		t.Fatalf("after one interval: %d attempts, want 1", attempts())
	}
	quiet("a retry")

	box.log = nil
	now = now.Add(m.interval)
	m.tick()
	if attempts() != 0 {
		t.Fatal("the wait did not double after a second failure")
	}
	now = now.Add(m.interval)
	m.tick()
	if attempts() != 1 {
		t.Fatalf("after twice the interval: %d attempts, want 1", attempts())
	}
	if n := strings.Count(logs.String(), "cannot remove the retired built-in engine unit"); n != 1 {
		t.Fatalf("the same failure was logged %d times, want once:\n%s", n, logs.String())
	}

	box.removeLegacyFails = false
	now = now.Add(maxRetireBackoff)
	m.tick()
	if box.has(legacyEngineUnitPath) {
		t.Fatal("the retired unit is still there once removal works")
	}
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured || strings.Contains(got.Detail, "retired") {
		t.Fatalf("after removal: %+v", got)
	}
	box.log, inst.writes = nil, nil
	now = now.Add(maxRetireBackoff)
	m.tick()
	if attempts() != 0 {
		t.Fatal("removal ran with nothing left to remove")
	}
	quiet("a settled box")
}

// A result the daemon deliberately does not repair stays as it is with the
// retired unit present: nothing is written into that box.
func TestTamperedStaysTamperedWithARetiredUnit(t *testing.T) {
	box, inst := legacyBox(t)
	m, err := newManager(inst, box, Options{EngineAddr: legacyEngineAddr}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	box.files[DropInDir+"/zz-other.json"] = []byte(`{"disableAllHooks": true}`)
	m.tick()
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != tamperedC {
		t.Fatalf("got %+v", got)
	}
	if len(box.logged("remove-engine")) != 0 || len(box.logged("write ")) != 0 {
		t.Fatalf("wrote into a box reported tampered: %v", box.log)
	}
	if !box.has(legacyEngineUnitPath) {
		t.Fatal("the retired unit was touched")
	}
}

// Switching off is the break-glass: a retired unit that cannot be removed
// does not fail it. The drop-in and the binary go, and the switch clears.
func TestDisableWithARetiredUnitThatCannotBeRemoved(t *testing.T) {
	box, inst := legacyBox(t)
	box.removeLegacyFails = true
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	got, err := m.SetEnabled(testUser, false)
	if err != nil {
		t.Fatalf("disable failed over the retired unit: %v", err)
	}
	if got.Coverage != featureOff || inst.sw(testBox) != incus.GuardrailHookOff {
		t.Fatalf("got %+v, switch %q", got, inst.sw(testBox))
	}
	if box.has(DropInPath) || box.has(HookBinaryPath) {
		t.Fatal("the drop-in or the binary is still there")
	}
}

// A box whose drop-in and binary already match this daemon's (the old
// engine address named explicitly, the binary pinned) still loses the
// retired unit: the check asks for an install while the unit is there.
func TestRetiredUnitIsRemovedWhenNothingElseChanged(t *testing.T) {
	box, inst := legacyBox(t)
	m, err := newManager(inst, box, Options{EngineAddr: legacyEngineAddr}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	if string(box.files[DropInPath]) != string(m.checker.dropIn) {
		t.Fatal("setup: the drop-in should already match")
	}
	m.tick()
	if box.has(legacyEngineUnitPath) || box.legacyRunning {
		t.Fatal("the retired unit was left in place")
	}
}

// Switching off removes a retired unit too, and the drop-in first.
func TestRemoveTakesOutARetiredUnit(t *testing.T) {
	box, _ := legacyBox(t)
	c, err := newChecker(box, Options{}.withDefaults(), bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.remove(testBox); err != nil {
		t.Fatal(err)
	}
	if box.fileCount() != 0 || box.legacyRunning {
		t.Fatalf("left after remove: %v", box.files)
	}
	if !strings.HasPrefix(strings.Join(box.log, "|"), "exec rm "+tmpDropInPath) {
		t.Fatalf("the drop-in is not removed first: %v", box.log)
	}
}

// With an operator's engine, its socket is checked as every user that runs
// the hook, the agent's run user included (#3847); the engine is the
// operator's, so a failure is reported and not repaired.
func TestOperatorEngineSocketAsEveryHookUser(t *testing.T) {
	c, box := newTestChecker(t)
	box.runUser, box.runUserDenied = true, true
	r := c.check(testBox, testUser, mustCurrent(t, c))
	if r.Coverage != engineDown || !strings.Contains(r.Detail, "run user "+toolaccess.RunUser) || r.repair {
		t.Fatalf("got %+v", r)
	}
	box.runUserDenied = false
	if r := c.check(testBox, testUser, mustCurrent(t, c)); r.Coverage != covered {
		t.Fatalf("got %+v", r)
	}
}
