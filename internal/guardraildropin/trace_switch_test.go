package guardraildropin

import (
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrailhook"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	traceOff        = pb.BoxTraceMode_BOX_TRACE_MODE_OFF
	traceOneSession = pb.BoxTraceMode_BOX_TRACE_MODE_ONE_SESSION
)

func traceMode(inst *fakeInstances) incus.TraceModeSwitch {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	return inst.boxes[testBox].TraceMode
}

func enabledManager(t *testing.T) (*Manager, *fakeBox, *fakeInstances) {
	t.Helper()
	m, box, inst := newTestManager(t, "Running", incus.GuardrailHookOff)
	if _, err := m.SetEnabled(testUser, true); err != nil {
		t.Fatal(err)
	}
	return m, box, inst
}

// The switch file must sit beside the pinned binary: that directory is
// root-owned, and removing the hook removes it.
func TestTraceSwitchFileIsInTheHookBinaryDir(t *testing.T) {
	if !strings.HasPrefix(guardrailhook.TraceSwitchPath, HookBinaryDir+"/") {
		t.Fatalf("%s is not under %s", guardrailhook.TraceSwitchPath, HookBinaryDir)
	}
}

func TestTraceOnWritesTheSwitchFileAndLeavesTheDropInAlone(t *testing.T) {
	m, box, inst := enabledManager(t)
	dropIn := string(box.files[DropInPath])
	if got, _ := m.Coverage(testUser); got.TraceMode != traceOff {
		t.Fatalf("before: trace mode %v, want off", got.TraceMode)
	}
	if len(box.logged("trace-switch")) != 0 {
		t.Fatal("a box with no trace mode had its switch file touched")
	}

	got, err := m.SetTraceMode(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.TraceMode != traceOneSession || !box.has(guardrailhook.TraceSwitchPath) || traceMode(inst) != incus.TraceModeOneSession {
		t.Fatalf("after on: %+v, file %t, key %q", got, box.has(guardrailhook.TraceSwitchPath), traceMode(inst))
	}
	if string(box.files[DropInPath]) != dropIn || strings.Contains(dropIn, "--trace") {
		t.Fatal("the managed drop-in changed, or names --trace")
	}
	// The coverage check still passes with the extra file in place.
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != covered {
		t.Fatalf("coverage with the switch file: %+v", got)
	}

	got, err = m.SetTraceMode(testUser, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.TraceMode != traceOff || box.has(guardrailhook.TraceSwitchPath) || traceMode(inst) != incus.TraceModeOff {
		t.Fatalf("after off: %+v, file %t, key %q", got, box.has(guardrailhook.TraceSwitchPath), traceMode(inst))
	}
	if !box.has(DropInPath) {
		t.Fatal("switching the trace off removed the drop-in")
	}
}

func TestTraceOnNeedsTheHook(t *testing.T) {
	m, box, inst := newTestManager(t, "Running", incus.GuardrailHookOff)
	if _, err := m.SetTraceMode(testUser, true); !errors.Is(err, ErrHookOff) {
		t.Fatalf("err = %v, want ErrHookOff", err)
	}
	if got, err := m.SetTraceMode(testUser, false); err != nil || got.TraceMode != traceOff {
		t.Fatalf("off with the hook off: %+v, %v", got, err)
	}
	if len(inst.writes) != 0 || box.fileCount() != 0 {
		t.Fatalf("wrote %v, files %v", inst.writes, box.files)
	}
	if _, err := m.SetTraceMode("nobody", true); !errors.Is(err, ErrBoxNotFound) {
		t.Fatalf("unknown box: %v", err)
	}
}

func TestPeriodicCheckPutsARemovedSwitchFileBack(t *testing.T) {
	m, box, _ := enabledManager(t)
	if _, err := m.SetTraceMode(testUser, true); err != nil {
		t.Fatal(err)
	}
	delete(box.files, guardrailhook.TraceSwitchPath) // a sudo user removed it
	m.tick()
	if !box.has(guardrailhook.TraceSwitchPath) {
		t.Fatal("the switch file was not restored")
	}
}

func TestTraceOnAStoppedBoxAppliesAtNextStart(t *testing.T) {
	m, box, inst := enabledManager(t)
	inst.set(testBox, func(b *incus.ContainerInfo) { b.State = "Stopped" })
	if got, err := m.SetTraceMode(testUser, true); err != nil || got.TraceMode != traceOneSession {
		t.Fatalf("on while stopped: %+v, %v", got, err)
	}
	if box.has(guardrailhook.TraceSwitchPath) {
		t.Fatal("wrote into a stopped box")
	}
	inst.set(testBox, func(b *incus.ContainerInfo) { b.State = "Running" })
	m.BoxStarted(testUser)
	if !box.has(guardrailhook.TraceSwitchPath) {
		t.Fatal("not written at start")
	}

	// And off while stopped: the file goes at the next start, then the key.
	inst.set(testBox, func(b *incus.ContainerInfo) { b.State = "Stopped" })
	if got, err := m.SetTraceMode(testUser, false); err != nil || got.TraceMode != traceOff {
		t.Fatalf("off while stopped: %+v, %v", got, err)
	}
	if traceMode(inst) != incus.TraceModeRemoving {
		t.Fatalf("key = %q, want removing", traceMode(inst))
	}
	inst.set(testBox, func(b *incus.ContainerInfo) { b.State = "Running" })
	m.BoxStarted(testUser)
	if box.has(guardrailhook.TraceSwitchPath) || traceMode(inst) != incus.TraceModeOff {
		t.Fatalf("after start: file %t, key %q", box.has(guardrailhook.TraceSwitchPath), traceMode(inst))
	}
}

func TestDisablingTheHookSwitchesTheTraceOff(t *testing.T) {
	m, box, inst := enabledManager(t)
	if _, err := m.SetTraceMode(testUser, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(testUser, false); err != nil {
		t.Fatal(err)
	}
	if box.fileCount() != 0 || traceMode(inst) != incus.TraceModeOff {
		t.Fatalf("files %v, key %q", box.files, traceMode(inst))
	}
	// Switching the hook back on does not resume the trace.
	got, err := m.SetEnabled(testUser, true)
	if err != nil || got.TraceMode != traceOff || box.has(guardrailhook.TraceSwitchPath) {
		t.Fatalf("after re-enable: %+v, %v", got, err)
	}
}

func TestTraceSwitchFailureIsReportedAndTheHookStays(t *testing.T) {
	m, box, _ := enabledManager(t)
	box.traceSwitchFails = true
	if _, err := m.SetTraceMode(testUser, true); err == nil {
		t.Fatal("no error from a switch file that could not be written")
	}
	m.tick()
	if got, _ := m.Coverage(testUser); got.Coverage != covered || !box.has(DropInPath) {
		t.Fatalf("the guardrail hook lost coverage over a trace switch failure: %+v", got)
	}
}

// #4385: the exec recorder is told before the switch file goes, with the
// trace or with the hook, so hook starts after that are not taken for hooks
// that failed to write a row.
func TestTraceOffIsToldBeforeTheSwitchFileGoes(t *testing.T) {
	for name, off := range map[string]func(m *Manager) error{
		"trace off": func(m *Manager) error { _, err := m.SetTraceMode(testUser, false); return err },
		"hook off":  func(m *Manager) error { _, err := m.SetEnabled(testUser, false); return err },
	} {
		t.Run(name, func(t *testing.T) {
			m, box, _ := enabledManager(t)
			if _, err := m.SetTraceMode(testUser, true); err != nil {
				t.Fatal(err)
			}
			var told []string
			m.SetTraceOffHook(func(container string) {
				if !box.has(guardrailhook.TraceSwitchPath) {
					t.Error("told after the switch file was removed")
				}
				told = append(told, container)
			})
			if err := off(m); err != nil {
				t.Fatal(err)
			}
			if len(told) != 1 || told[0] != testBox {
				t.Errorf("told %v, want %q once", told, testBox)
			}
		})
	}
}
