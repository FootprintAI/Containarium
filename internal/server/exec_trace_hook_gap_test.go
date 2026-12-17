package server

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/trace/correlate"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeHookProcs is /proc for hook processes: host pid -> what it says.
type fakeHookProcs map[uint32]hookProc

func (f fakeHookProcs) HookProc(hostPID, _ uint32) (hookProc, bool) {
	p, ok := f[hostPID]
	return p, ok
}

var (
	hookBinNew = exeIdentity{dev: 1, ino: 42, size: 1000, mtime: 1, ctime: 1}
	hookBinOld = exeIdentity{dev: 1, ino: 41, size: 900, mtime: 1, ctime: 1}
)

// hookGapRig follows one one-session box with fake hook processes.
type hookGapRig struct {
	*execTraceRig
	procs  fakeHookProcs
	losses *fakeBoxLosses
}

func newHookGapRig(t *testing.T) *hookGapRig {
	g := &hookGapRig{execTraceRig: newExecTraceRig(t, &memTraceStore{}, "alice-container"), procs: fakeHookProcs{}, losses: &fakeBoxLosses{}}
	g.r.hookProcs = g.procs
	g.r.SetBoxLosses(g.losses)
	return g
}

// start is the kernel seeing parent start the hook binary for event at
// t0+sec, as host pid; the process is box pid nsPID running bin.
func (g *hookGapRig) start(sec int, hostPID, nsPID, parent uint32, bin exeIdentity, event string) {
	g.procs[hostPID] = hookProc{nsPID: nsPID, exe: bin}
	g.exec(g.box, sec, hostPID, parent, guardraildropin.HookBinaryPath, "guardrail", "hook", event, "--engine", "unix:///x")
}

// row is the hook's row, stamped at t0+sec, naming box pid pid.
func (g *hookGapRig) row(sec int, pid uint32, result bool) {
	g.r.Hook(correlate.Mark{Container: g.box, At: execTraceT0.Add(time.Duration(sec) * time.Second), SessionID: "s1", PromptID: "p1", HookPID: pid, ToolResult: result})
}

func (g *hookGapRig) noRow() uint64 {
	n, _, _ := g.losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_HOOK_NO_ROW)
	return n
}

// prove: the client's binary leaves rows that name their process.
func (g *hookGapRig) prove(sec int) {
	g.start(sec, 600, 10, pidClient, hookBinNew, "PreToolUse")
	g.row(sec, 10, false)
}

// A hook start the kernel saw that left no row is a box gap at its time, once
// the box's rows of that time were collected; the match is on the hook's pid
// in the box, never the host's.
func TestExecTrace_HookStartWithNoRowIsAGap(t *testing.T) {
	g := newHookGapRig(t)
	g.prove(1)
	g.start(5, 601, 11, pidClient, hookBinNew, "PreToolUse")  // writes its row
	g.row(5, 11, false)                                       //
	g.start(6, 602, 12, pidClient, hookBinNew, "PostToolUse") // writes its row
	g.row(6, 12, true)                                        //
	g.start(8, 603, 13, pidClient, hookBinNew, "PreToolUse")  // leaves none
	g.row(8, 603, false)                                      // a row naming the host pid is not its row
	g.start(9, 604, 14, pidClient, hookBinNew, "PostToolUse") // leaves none
	g.collected(30, false)                                    // not yet past the window
	if n := g.noRow(); n != 0 {
		t.Fatalf("%d gaps before the rows of that time were collected", n)
	}
	g.collected(60, false)
	n, from, to := g.losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_HOOK_NO_ROW)
	if n != 2 || !from.Equal(execTraceT0.Add(8*time.Second)) || !to.Equal(execTraceT0.Add(9*time.Second)) {
		t.Fatalf("noted %d over %v..%v, want 2 over t0+8s..t0+9s", n, from, to)
	}
	onlySource(t, g.losses.notes, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT)
	if st := g.r.Stats(g.box); st.HookNoRow != 2 {
		t.Errorf("stats %+v", st)
	}
	g.collected(120, false)
	if n := g.noRow(); n != 2 {
		t.Errorf("judged again: %d", n)
	}
}

// Each innocent reason for a hook start with no row stays quiet.
func TestExecTrace_HookStartWithNoRowFalsePositives(t *testing.T) {
	for name, run := range map[string]func(g *hookGapRig){
		"events that write no row": func(g *hookGapRig) {
			g.prove(1)
			for i, ev := range []string{"SessionStart", "PostToolBatch", "InstructionsLoaded", "--help"} {
				g.start(2+i, uint32(610+i), uint32(20+i), pidClient, hookBinNew, ev) // #nosec G115 -- test pids
			}
		},
		"UserPromptSubmit the prompt wrapper recorded": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidClient, hookBinNew, "UserPromptSubmit")
		},
		"smoke test or a hand run: a client never seen leaving rows": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidSSH, hookBinNew, "PreToolUse")
		},
		"another subcommand of the binary": func(g *hookGapRig) {
			g.prove(1)
			g.exec(g.box, 2, 610, pidClient, guardraildropin.HookBinaryPath, "guardrail", "flush")
		},
		"older hook binary: rows name no process": func(g *hookGapRig) {
			g.start(1, 600, 10, pidClient, hookBinOld, "PreToolUse")
			g.row(1, 0, false)
			g.start(2, 610, 20, pidClient, hookBinOld, "PreToolUse")
		},
		"the binary changed under the client": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidClient, hookBinOld, "PreToolUse")
		},
		"a start before the first row (the switch not yet on)": func(g *hookGapRig) {
			g.start(1, 610, 20, pidClient, hookBinNew, "PreToolUse")
			g.prove(2)
		},
		"process gone or not in the box's own pid namespace": func(g *hookGapRig) {
			g.prove(1)
			g.exec(g.box, 2, 610, pidClient, guardraildropin.HookBinaryPath, "guardrail", "hook", "PreToolUse")
		},
		"rows of that time already known lost": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidClient, hookBinNew, "PreToolUse")
			g.collected(40, true)
		},
		"a round skipped rows it could not read": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidClient, hookBinNew, "PreToolUse")
			g.r.RowsUnreadable(g.box, execTraceT0.Add(10*time.Second))
		},
		"the trace is being switched off": func(g *hookGapRig) {
			g.prove(1)
			g.r.TraceSwitchingOff(g.box)
			g.start(2, 610, 20, pidClient, hookBinNew, "PreToolUse")
		},
		"the row arrives a round later": func(g *hookGapRig) {
			g.prove(1)
			g.start(2, 610, 20, pidClient, hookBinNew, "PreToolUse")
			g.collected(20, false)
			g.row(2, 20, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newHookGapRig(t)
			run(g)
			g.collected(60, false)
			g.collected(120, false)
			if n := g.noRow(); n != 0 {
				t.Errorf("%d gaps noted: %+v", n, g.losses.notes)
			}
		})
	}
}

// A box followed afresh must prove its client again: the proof was for the
// period the trace was on.
func TestExecTrace_HookProofIsPerFollowingPeriod(t *testing.T) {
	g := newHookGapRig(t)
	g.prove(1)
	g.collected(40, false)
	g.r.SetBoxes(nil) // the box left one-session mode
	g.r.SetBoxes(g.containers())
	g.start(50, 610, 20, pidClient, hookBinNew, "PreToolUse")
	g.collected(100, false)
	if n := g.noRow(); n != 0 {
		t.Errorf("%d gaps noted after the box was followed afresh", n)
	}
}

// /proc gives the hook's pid in the box only for a process that is still the
// hook binary under the recorded parent, one pid namespace down.
func TestProcHookReader(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "containarium")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	proc := func(pid int, status, exe string) {
		dir := filepath.Join(root, fmt.Sprint(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	proc(700, "Name:\tcontainarium\nPPid:\t500\nNSpid:\t700\t31\n", bin)
	proc(701, "PPid:\t500\nNSpid:\t701\t32\t3\n", bin)        // nested pid namespace
	proc(702, "PPid:\t500\nNSpid:\t702\n", bin)               // the host's own
	proc(703, "PPid:\t500\nNSpid:\t703\t33\n", "/usr/bin/sh") // another program now
	r := procHookReader{root: root, bin: bin}
	if p, ok := r.HookProc(700, 500); !ok || p.nsPID != 31 || p.exe == (exeIdentity{}) {
		t.Errorf("HookProc(700) = %+v, %v", p, ok)
	}
	if _, ok := r.HookProc(700, 501); ok {
		t.Error("another parent accepted")
	}
	for _, pid := range []uint32{701, 702, 703, 799} {
		if p, ok := r.HookProc(pid, 500); ok {
			t.Errorf("HookProc(%d) = %+v, want not told", pid, p)
		}
	}
}
