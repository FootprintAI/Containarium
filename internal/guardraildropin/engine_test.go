package guardraildropin

import (
	"bytes"
	"errors"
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
	oldDropIn, err := Render(DefaultHookTimeout, legacyEngineAddr, false, false)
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
// retired unit: the check flags it and the manager removes it.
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

// newNoEngineChecker is a checker with the default flags (no engine), its
// files installed.
func newNoEngineChecker(t *testing.T) (*checker, *fakeBox) {
	t.Helper()
	box := newFakeBox()
	c, err := newChecker(box, Options{}.withDefaults(), bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return testNow }
	if err := c.install(testBox, testUser); err != nil {
		t.Fatal(err)
	}
	return c, box
}

// With no engine the client is still checked first: its fields are filled
// in every case, a client below the minimum is reported as such, and
// tampering still wins. The firing check then runs as it does with an
// engine. Only then is the box reported not configured, with a detail that
// says what is known about the client and its hooks.
func TestNoEngineCoverageKeepsTheClientState(t *testing.T) {
	t.Run("old client", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.version = "2.0.0 (Claude Code)"
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != tooOld || r.ClientVersion != "2.0.0" || !r.ClientInstalled {
			t.Fatalf("got %+v", r)
		}
		if strings.Contains(r.Detail, "deny every tool call") {
			t.Errorf("a client below the minimum is not known to run the hooks: %q", r.Detail)
		}
	})
	// The client lookup can miss a client (one under a path it does not
	// search) that the firing check still sees running.
	t.Run("no client found, no process", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.claudeStat = ""
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != notConfigured || r.ClientInstalled || !strings.Contains(r.Detail, "no client was found") || strings.Contains(r.Detail, "seen firing") {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("no client found, long-running process with no stamp", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.claudeStat = ""
		box.ps = "41 9960 alice claude\n"
		if r := c.check(testBox, testUser, mustCurrent(t, c)); r.Coverage != notFiring || r.ClientInstalled {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("no client found, long-running process with a stamp", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.claudeStat = ""
		box.ps = "41 900 alice claude\n"
		box.stamps["41"] = epoch(-10 * time.Minute)
		if r := c.check(testBox, testUser, mustCurrent(t, c)); r.Coverage != notConfigured || !strings.Contains(r.Detail, "seen firing") {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("current client, no session long enough to judge", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.ps = "41 30 alice claude\n"
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != notConfigured || !r.ClientInstalled || r.ClientVersion != "2.1.326" || !strings.Contains(r.Detail, "no client session has run long enough") {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("current client, long-running with no hook stamp", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.ps = "41 9960 alice claude\n"
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != notFiring || !r.ClientInstalled || r.ClientVersion != "2.1.326" {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("current client, long-running with a hook stamp", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.ps = "41 900 alice claude\n"
		box.stamps["41"] = epoch(-10 * time.Minute)
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != notConfigured || !r.ClientInstalled || !strings.Contains(r.Detail, "seen firing") {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("tampered", func(t *testing.T) {
		c, box := newNoEngineChecker(t)
		box.files[DropInPath] = []byte(`{"hooks":{}}`)
		if r := c.check(testBox, testUser, mustCurrent(t, c)); r.Coverage != tamperedC {
			t.Fatalf("got %+v", r)
		}
	})
}

// A stopped box with no engine is reported not configured without a look
// inside: no check time, and the client is reported as not known rather
// than as missing.
func TestNoEngineStoppedBoxDoesNotClaimTheClientState(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Stopped", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Coverage(testUser)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage != notConfigured || !got.EngineNotConfigured || !got.CheckedAt.IsZero() || !strings.Contains(got.Detail, "client is not known") {
		t.Fatalf("got %+v", got)
	}
	m2, err := newManager(inst, box, operatorEngine, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := m2.Coverage(testUser); got.EngineNotConfigured || got.Coverage != unknownC {
		t.Fatalf("with an engine configured: %+v", got)
	}
}

// The retry state is dropped when the retired unit goes away by other
// means, and when the box is deleted.
func TestRetireStateIsForgotten(t *testing.T) {
	box, inst := legacyBox(t)
	box.removeLegacyFails = true
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	retrying := func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.retiring[testBox] != nil }
	if !retrying() {
		t.Fatal("no retry state after a failed removal")
	}
	delete(box.files, legacyEngineUnitPath)
	m.tick()
	if retrying() {
		t.Fatal("retry state kept after the unit went away")
	}

	box.files[legacyEngineUnitPath] = []byte("again")
	m.tick()
	if !retrying() {
		t.Fatal("setup: no retry state")
	}
	inst.mu.Lock()
	delete(inst.boxes, testBox)
	inst.mu.Unlock()
	m.tick()
	if retrying() {
		t.Fatal("retry state kept for a deleted box")
	}
}

// One failed check (it did not look for the unit) keeps the removal
// backoff: no early retry, no second log line.
func TestRetireBackoffSurvivesAFailedCheck(t *testing.T) {
	box, inst := legacyBox(t)
	box.removeLegacyFails = true
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	m.checker.clock = func() time.Time { return now }
	m.tick()
	m.mu.Lock()
	next := m.retiring[testBox].next
	m.mu.Unlock()
	box.execErr = errors.New("box unreachable") // the check fails: UNKNOWN
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != unknownC {
		t.Fatalf("setup: got %+v", got)
	}
	m.mu.Lock()
	st := m.retiring[testBox]
	m.mu.Unlock()
	if st == nil || !st.next.Equal(next) {
		t.Fatalf("retry state after a failed check: %+v", st)
	}
}

// In the repair branch an install that fails after the check stores its own
// result; a successful removal of the retired unit right after must not
// replace it with the pre-install result.
func TestInstallFailureSurvivesARetiredUnitRemoval(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	if !box.has(DropInPath) {
		t.Fatal("setup: not installed")
	}
	// The retired unit is back, the drop-in is gone (repair), and the
	// reinstall fails.
	box.files[legacyEngineUnitPath] = []byte("[Service]\n")
	delete(box.files, DropInPath)
	box.smokeBroken = true
	m.tick()
	got, _ := m.Coverage(testUser)
	if box.has(legacyEngineUnitPath) {
		t.Fatalf("setup: the retired unit was not removed: %+v", got)
	}
	if got.Coverage != notInstalledC || !strings.Contains(got.Detail, "could not install") || strings.Contains(got.Detail, "retired") {
		t.Fatalf("the install failure was overwritten: %+v", got)
	}
}

// A check interval over the backoff cap is not shortened: the wait stays
// at the interval.
func TestRetireBackoffNeverDropsBelowTheInterval(t *testing.T) {
	box, inst := legacyBox(t)
	box.removeLegacyFails = true
	m, err := newManager(inst, box, Options{CheckInterval: 3 * time.Hour}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	m.checker.clock = func() time.Time { return now }
	for i := 0; i < 4; i++ {
		m.tick()
		now = now.Add(3 * time.Hour)
	}
	m.mu.Lock()
	delay := m.retiring[testBox].delay
	m.mu.Unlock()
	if delay != 3*time.Hour {
		t.Fatalf("delay %v, want 3h", delay)
	}
}

// A check that fails after the client step keeps what that step found,
// with or without an engine: the process listing, a stamp read, and on
// the engine path the unit check and the socket test.
func TestFailureAfterTheClientStepKeepsTheClient(t *testing.T) {
	type tc struct {
		name string
		opts Options
		fail func(*fakeBox)
	}
	cases := []tc{
		{"systemctl, engine", operatorEngine, func(b *fakeBox) { b.systemctlErr = errors.New("systemctl failed") }},
		{"socket test, engine", operatorEngine, func(b *fakeBox) { b.socketErr = errors.New("socket test failed") }},
	}
	for name, opts := range map[string]Options{"no engine": {}, "engine": operatorEngine} {
		cases = append(cases,
			tc{"ps, " + name, opts, func(b *fakeBox) { b.psErr = errors.New("ps failed") }},
			tc{"stamp read, " + name, opts, func(b *fakeBox) {
				b.ps = "41 900 alice claude\n"
				b.stampErr = errors.New("stamp read failed")
			}})
	}
	for _, k := range cases {
		box := newFakeBox()
		c, err := newChecker(box, k.opts.withDefaults(), bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		c.clock = func() time.Time { return testNow }
		if err := c.install(testBox, testUser); err != nil {
			t.Fatal(err)
		}
		k.fail(box)
		r := c.check(testBox, testUser, mustCurrent(t, c))
		if r.Coverage != unknownC || !r.ClientInstalled || r.ClientVersion != "2.1.326" {
			t.Errorf("%s: got %+v", k.name, r)
		}
	}
}

// A stat failure while looking for the retired unit is not "the unit is
// gone": it neither flags the result nor clears the retry state.
func TestRetiredUnitStatErrorIsNotGone(t *testing.T) {
	c, box := newNoEngineChecker(t)
	box.meta[legacyEngineUnitPath] = "regular file|x|644"
	r := Result{Coverage: notConfigured}
	c.markRetiredUnit(testBox, &r)
	if r.retiredUnit || r.retiredUnitGone {
		t.Fatalf("got %+v", r)
	}
}

// With no engine configured the install's smoke test needs a deny
// decision: a hook binary from before the built-in rules were removed
// answers with an empty answer (allow) and is refused, leaving no drop-in.
// With an engine the exit status alone is checked, as before.
func TestSmokeRequiresADenyWithNoEngine(t *testing.T) {
	t.Run("no engine, binary allows", func(t *testing.T) {
		box := newFakeBox()
		box.hookAllows = true
		c, err := newChecker(box, Options{}.withDefaults(), bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		err = c.install(testBox, testUser)
		if !errors.Is(err, errNoDeny) || !strings.Contains(err.Error(), "refresh it") {
			t.Fatalf("install: %v", err)
		}
		if box.has(DropInPath) {
			t.Fatal("a drop-in was left naming a binary that does not deny")
		}
	})
	t.Run("no engine, binary denies", func(t *testing.T) {
		box := newFakeBox()
		c, err := newChecker(box, Options{}.withDefaults(), bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.install(testBox, testUser); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("engine configured, empty answer", func(t *testing.T) {
		box := newFakeBox()
		box.hookAllows = true
		c, err := newChecker(box, operatorEngine.withDefaults(), bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.install(testBox, testUser); err != nil {
			t.Fatal(err)
		}
	})
}

// A box that already holds a binary that does not deny, with files that
// match this daemon's (installed before the check existed), is not
// reported as denying: the check asks for a repair, the reinstall's smoke
// test fails, the drop-in is removed and the box reports NOT_INSTALLED.
func TestInstalledBinaryThatDoesNotDenyIsNotReportedAsDenying(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick() // installs
	m.tick() // checks
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured {
		t.Fatalf("setup: %+v", got)
	}

	// A new daemon run, and the box's binary is one that allows.
	box.hookAllows = true
	m, err = newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	r := m.checker.check(testBox, testUser, mustCurrent(t, m.checker))
	if r.Coverage != notInstalledC || !r.repair || !strings.Contains(r.Detail, "did not deny") {
		t.Fatalf("check: %+v", r)
	}
	m.tick()
	got, _ := m.Coverage(testUser)
	if got.Coverage != notInstalledC || !strings.Contains(got.Detail, "did not deny") || strings.Contains(got.Detail, "deny every tool call") {
		t.Fatalf("after the repair: %+v", got)
	}
	if box.has(DropInPath) {
		t.Fatal("the drop-in was left in place")
	}
}

func TestDeniesPreToolUse(t *testing.T) {
	deny := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r"}}`
	for _, tc := range []struct {
		out  string
		want bool
	}{
		{deny + "\n", true},
		{"a log line on stderr\n" + deny + "\n", true},
		{"", false},
		{"\n", false},
		{`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`, false},
		{`{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"deny"}}`, false},
		{`{"decision":"block","reason":"deny"}`, false},
		{`text mentioning "permissionDecision":"deny" outside JSON`, false},
		{`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"`, false},
	} {
		if got := deniesPreToolUse(tc.out); got != tc.want {
			t.Errorf("deniesPreToolUse(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
}

// The re-check acts only on a definite answer. A smoke run that cannot
// complete (here a non-zero exit, as when the box cannot make its
// throw-away HOME) leaves the drop-in in place, reports UNKNOWN and is not
// remembered as verified; a later check with a run that completes and
// denies reports ENGINE_NOT_CONFIGURED and remembers it.
func TestRecheckThatCannotRunLeavesTheDropIn(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	m.tick()

	box.hookExit = 97 // a new daemon run, and the smoke run fails
	m, err = newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	m.checker.clock = func() time.Time { return now }
	m.tick()
	got, _ := m.Coverage(testUser)
	if got.Coverage != unknownC || !strings.Contains(got.Detail, "left in place") || !got.ClientInstalled {
		t.Fatalf("got %+v", got)
	}
	if !box.has(DropInPath) {
		t.Fatal("the drop-in was removed on a smoke run that could not complete")
	}
	verified := func() bool { m.checker.mu.Lock(); defer m.checker.mu.Unlock(); return m.checker.denyVerified[testBox] }
	if verified() {
		t.Fatal("a run that could not complete was remembered as verified")
	}

	box.hookExit = 0
	now = now.Add(m.interval) // the next attempt is one interval later
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured {
		t.Fatalf("after a run that completes: %+v", got)
	}
	if !verified() {
		t.Fatal("a denying run was not remembered")
	}
}

// The smoke run happens once per box per daemon run: the install marks the
// box verified, and a new daemon run checks once, then not again.
func TestSmokeRunsOncePerBoxPerDaemonRun(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick() // installs: one smoke run
	if n := len(box.smokeRuns); n != 1 {
		t.Fatalf("install: %d smoke runs, want 1", n)
	}
	m.tick()
	m.tick()
	if n := len(box.smokeRuns); n != 1 {
		t.Fatalf("checks after the install ran the smoke test again: %d runs", n)
	}

	m, err = newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	m.tick()
	m.tick()
	if n := len(box.smokeRuns); n != 2 {
		t.Fatalf("a new daemon run: %d smoke runs in total, want 2", n)
	}
}

// installedNoEngineBox is a box with this daemon's files installed and
// checked, with no engine, and a new daemon run (so the re-check runs).
func installedNoEngineBox(t *testing.T) (*fakeBox, *fakeInstances, *Manager, *time.Time) {
	t.Helper()
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	m.tick()
	m, err = newManager(inst, box, Options{}, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	m.checker.clock = func() time.Time { return now }
	box.smokeRuns = nil
	return box, inst, m, &now
}

// A re-check that cannot complete for any reason (a non-zero exit, an
// in-box timeout, an exec error) leaves the drop-in and reports UNKNOWN.
func TestRecheckFailuresLeaveTheDropIn(t *testing.T) {
	for name, fail := range map[string]func(*fakeBox){
		"non-zero exit": func(b *fakeBox) { b.hookExit = 2 },
		"timeout":       func(b *fakeBox) { b.hookExit = 124 },
		"exec error":    func(b *fakeBox) { b.smokeErr = errors.New("exec failed") },
	} {
		box, _, m, _ := installedNoEngineBox(t)
		fail(box)
		m.tick()
		got, _ := m.Coverage(testUser)
		if got.Coverage != unknownC || !strings.Contains(got.Detail, "left in place") || !box.has(DropInPath) {
			t.Errorf("%s: got %+v, drop-in present %v", name, got, box.has(DropInPath))
		}
	}
}

// A re-check that fails every time costs one attempt per backoff window:
// the next check after one interval, then twice as long each time. The
// failure is logged once, and after recheckEscalation attempts the detail
// says how many checks could not verify. A run that completes clears it.
func TestRecheckBacksOff(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	box, _, m, now := installedNoEngineBox(t)
	box.hookExit = 2
	runs := func() int { return len(box.smokeRuns) }
	iv := m.interval
	m.tick() // attempt 1; next after iv
	m.tick()
	if runs() != 1 {
		t.Fatalf("inside the wait: %d runs, want 1", runs())
	}
	*now = now.Add(iv)
	m.tick() // attempt 2; next after 2iv
	*now = now.Add(iv)
	m.tick()
	if runs() != 2 {
		t.Fatalf("the wait did not double: %d runs, want 2", runs())
	}
	*now = now.Add(iv)
	m.tick() // attempt 3
	if runs() != 3 {
		t.Fatalf("after twice the interval: %d runs, want 3", runs())
	}
	got, _ := m.Coverage(testUser)
	if got.Coverage != unknownC || !strings.Contains(got.Detail, "could not verify for 3 checks") || !box.has(DropInPath) {
		t.Fatalf("got %+v", got)
	}
	if n := strings.Count(logs.String(), "cannot verify that the installed hook binary denies"); n != 1 {
		t.Fatalf("logged %d times, want once:\n%s", n, logs.String())
	}

	box.hookExit = 0
	*now = now.Add(4 * iv)
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != notConfigured {
		t.Fatalf("after a run that completes: %+v", got)
	}
	m.checker.mu.Lock()
	st := m.checker.rechecks[testBox]
	m.checker.mu.Unlock()
	if st != nil {
		t.Fatalf("the wait was not cleared: %+v", st)
	}
}

// The retired unit is removed while the re-check cannot complete: its
// removal does not wait for the re-check.
func TestRetiredUnitIsRemovedWhileTheRecheckIsUnknown(t *testing.T) {
	box, _, m, _ := installedNoEngineBox(t)
	box.files[legacyEngineUnitPath] = []byte("[Service]\n")
	box.hookExit = 2
	m.tick()
	if box.has(legacyEngineUnitPath) {
		t.Fatal("the retired unit was not removed")
	}
	got, _ := m.Coverage(testUser)
	if got.Coverage != unknownC || strings.Contains(got.Detail, "retired") || !box.has(DropInPath) {
		t.Fatalf("got %+v", got)
	}
}

// With an engine configured there is no re-check: checks after the
// install run no smoke test, whatever the hook would answer.
func TestNoRecheckWithAnEngine(t *testing.T) {
	box := newFakeBox()
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOn}}}
	m, err := newManager(inst, box, operatorEngine, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	m.tick()
	m, err = newManager(inst, box, operatorEngine, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	m.checker.clock = func() time.Time { return testNow }
	box.smokeRuns, box.hookExit = nil, 2
	m.tick()
	m.tick()
	if len(box.smokeRuns) != 0 {
		t.Fatalf("%d smoke runs with an engine configured", len(box.smokeRuns))
	}
	if got, _ := m.Coverage(testUser); got.Coverage != covered {
		t.Fatalf("got %+v", got)
	}
}
