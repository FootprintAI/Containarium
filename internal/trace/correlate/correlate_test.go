package correlate

import (
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	box = "box-a"

	direct      = pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT
	lineage     = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
	boxInferred = pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED
	temporal    = pb.TraceAttribution_TRACE_ATTRIBUTION_TEMPORAL
	unattrib    = pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
	boxReported = pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED
)

// Host pids used throughout: the agent's client process, an sshd session and
// their children.
const (
	agentPID = 100
	sshPID   = 200
)

var t0 = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

type liveProc struct {
	ppid  uint32
	start uint64
}

// fakeParents is the live process tree, by pid.
type fakeParents map[uint32]liveProc

func (f fakeParents) Parent(pid uint32) (uint32, uint64, bool) {
	p, ok := f[pid]
	return p.ppid, p.start, ok
}

// newBox returns a correlator in which the agent's hook has fired once at
// second 0 (so agentPID is known as the agent) and sshd's session hangs off
// the box's init.
func newBox() *Correlator {
	c := New(fakeParents{sshPID: {ppid: 1}})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	return c
}

func exec(c *Correlator, sec int, pid, ppid uint32) Lineage {
	return c.Exec(Exec{Container: box, At: at(sec), PID: pid, PPID: ppid})
}

func TestTwoConsecutivePromptsAreSeparated(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	a := exec(c, 11, 110, agentPID)
	c.Hook(Mark{Container: box, At: at(20), SessionID: "s1", PromptID: "pB"})
	b := exec(c, 21, 120, agentPID)

	want := Verdict{SessionID: "s1", PromptID: "pA", Attribution: lineage, IdentitySource: boxReported}
	if got := c.Resolve(box, a, at(11)); got != want {
		t.Errorf("exec under prompt A = %+v, want %+v", got, want)
	}
	want.PromptID = "pB"
	if got := c.Resolve(box, b, at(21)); got != want {
		t.Errorf("exec under prompt B = %+v, want %+v", got, want)
	}
}

// A tool call row carries the prompt id too, so a prompt whose own row was
// lost is still told apart once one of its tool calls is recorded.
func TestToolCallRowAlsoOpensItsPrompt(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	c.Hook(Mark{Container: box, At: at(20), SessionID: "s1", PromptID: "pB"}) // a TOOL_CALL row of pB
	if got := c.Resolve(box, exec(c, 21, 120, agentPID), at(21)); got.PromptID != "pB" {
		t.Errorf("prompt = %q, want pB", got.PromptID)
	}
}

func TestBackgroundProcessOfPromptAStaysWithA(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	exec(c, 11, 110, agentPID) // `nohup server &`, started by a tool call of A
	c.Hook(Mark{Container: box, At: at(20), SessionID: "s1", PromptID: "pB"})

	// During B the server starts a worker, and the worker a helper.
	worker := exec(c, 25, 111, 110)
	helper := exec(c, 26, 112, 111)
	for name, l := range map[string]Lineage{"worker": worker, "helper": helper} {
		got := c.Resolve(box, l, at(26))
		if got.PromptID != "pA" || got.Attribution != lineage || got.SessionID != "s1" {
			t.Errorf("%s = %+v, want prompt pA by process lineage", name, got)
		}
	}
	// The same process running a second program is still A's.
	if got := c.Resolve(box, exec(c, 27, 111, 110), at(27)); got.PromptID != "pA" {
		t.Errorf("re-exec = %+v, want prompt pA", got)
	}
}

func TestConcurrentSSHUserIsNotTheAgent(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})

	shell := exec(c, 12, 210, sshPID) // the login shell: parent is sshd, then init
	child := exec(c, 13, 211, 210)    // what the SSH user ran in it
	for name, l := range map[string]Lineage{"shell": shell, "child": child} {
		got := c.Resolve(box, l, at(13))
		want := Verdict{SessionID: "s1", Attribution: unattrib, IdentitySource: boxReported}
		if got != want {
			t.Errorf("ssh %s = %+v, want %+v", name, got, want)
		}
	}
}

func TestUnknownAncestryIsBoxInferredWithNoPrompt(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	// The parent already exited: nothing says where this process came from.
	got := c.Resolve(box, exec(c, 12, 310, 300), at(12))
	want := Verdict{SessionID: "s1", Attribution: boxInferred, IdentitySource: boxReported}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// A descendant reached only through a parent that never ran a program of its
// own (a forked subshell) is the agent's, but when its chain began is not
// known, so it is given no prompt.
func TestAgentDescendantThroughUnseenParentGetsNoPrompt(t *testing.T) {
	c := New(fakeParents{400: {ppid: agentPID}})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	got := c.Resolve(box, exec(c, 12, 401, 400), at(12))
	want := Verdict{SessionID: "s1", Attribution: lineage, IdentitySource: boxReported}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestNoSessionKnownIsUnattributedWithoutIDs(t *testing.T) {
	c := newBox()
	l := exec(c, 5, 110, agentPID)
	if got, want := c.Resolve(box, l, at(5)), (Verdict{Attribution: unattrib}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// Another box's session is never borrowed.
	c.Hook(Mark{Container: "box-b", At: at(1), SessionID: "other", PromptID: "p"})
	if got := c.Resolve(box, l, at(5)); got.SessionID != "" {
		t.Errorf("borrowed session %q from another box", got.SessionID)
	}
}

// A process started before its session's first recorded prompt is the
// agent's, with no prompt: none had been recorded yet.
func TestAgentProcessBeforeFirstPromptHasNoPrompt(t *testing.T) {
	c := newBox()
	l := exec(c, 5, 110, agentPID)
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	got := c.Resolve(box, l, at(12)) // still running, observed again later
	want := Verdict{SessionID: "s1", Attribution: lineage, IdentitySource: boxReported}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// The agent's own process is only known once its hook has been seen. What it
// started before that is not claimed for it.
func TestChildBeforeAnyHookIsNotClaimed(t *testing.T) {
	c := New(fakeParents{agentPID: {ppid: 1}})
	l := c.Exec(Exec{Container: box, At: at(0), PID: 105, PPID: agentPID})
	c.Hook(Mark{Container: box, At: at(0), SessionID: "s1", PromptID: "pA"})
	if got := c.Resolve(box, l, at(0)); got.Attribution != unattrib {
		t.Errorf("got %+v, want unattributed", got)
	}
}

// A pid that was the agent and then runs another program is a different
// program, or a reused pid: it stops being the agent.
func TestAgentPIDThatExecsIsNoLongerTheAgent(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	exec(c, 30, agentPID, 1)
	if got := c.Resolve(box, exec(c, 31, 130, agentPID), at(31)); got.Attribution != unattrib {
		t.Errorf("child of the reused pid = %+v, want unattributed", got)
	}
}

// A reused pid with a different parent does not inherit the old process's tie.
func TestReusedPIDDoesNotInherit(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	exec(c, 2, 110, agentPID)
	if got := c.Resolve(box, exec(c, 40, 110, sshPID), at(40)); got.Attribution != unattrib || got.PromptID != "" {
		t.Errorf("reused pid = %+v, want unattributed with no prompt", got)
	}
}

func TestLineageOfLooksUpAProcessForOtherEvents(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	exec(c, 11, 110, agentPID)
	if got := c.Resolve(box, c.LineageOf(box, 110, 0), at(15)); got.PromptID != "pA" || got.Attribution != lineage {
		t.Errorf("known pid = %+v, want prompt pA by lineage", got)
	}
	if got := c.Resolve(box, c.LineageOf(box, sshPID, 0), at(15)); got.Attribution != unattrib {
		t.Errorf("sshd = %+v, want unattributed", got)
	}
	if got := c.Resolve(box, c.LineageOf(box, 999, 0), at(15)); got.Attribution != boxInferred {
		t.Errorf("unknown pid = %+v, want box-inferred", got)
	}
	if got := c.Resolve(box, c.LineageOf(box, agentPID, 0), at(15)); got.Attribution != lineage || got.PromptID != "" {
		t.Errorf("the agent itself = %+v, want lineage with no prompt", got)
	}
}

func TestNeverDirectAndNeverTemporal(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	for i, l := range []Lineage{
		exec(c, 11, 110, agentPID), exec(c, 12, 111, 110), exec(c, 13, 210, sshPID),
		exec(c, 14, 310, 300), c.LineageOf(box, agentPID, 0), {},
	} {
		if got := c.Resolve(box, l, at(15)).Attribution; got == direct || got == temporal {
			t.Errorf("case %d: attribution %v from a kernel event", i, got)
		}
	}
}

func TestMarksArriveOutOfOrderAndSessionsChange(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(20), SessionID: "s2", PromptID: "pB"})
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"}) // another user's spool, read second
	c.Hook(Mark{Container: box, At: at(15), SessionID: "", PromptID: "x"})    // no session: not a mark

	old := exec(c, 11, 110, agentPID)
	if got := c.Resolve(box, old, at(25)); got.SessionID != "s1" || got.PromptID != "pA" {
		t.Errorf("process of the earlier session = %+v, want s1/pA", got)
	}
	if got := c.Resolve(box, exec(c, 16, 210, sshPID), at(16)); got.SessionID != "s1" {
		t.Errorf("session at second 16 = %q, want s1", got.SessionID)
	}
	if got := c.Resolve(box, exec(c, 22, 211, sshPID), at(22)); got.SessionID != "s2" {
		t.Errorf("session at second 22 = %q, want s2", got.SessionID)
	}
}

func TestCoveredFollowsCollection(t *testing.T) {
	c := newBox()
	if c.Covered(box, at(5)) {
		t.Error("covered before any collection")
	}
	c.Collected(box, at(30))
	c.Collected(box, at(20)) // never moves back
	if !c.Covered(box, at(30)) || c.Covered(box, at(31)) || c.Covered("box-b", at(5)) {
		t.Error("covered must be true up to the last collection of that box only")
	}
}

func TestForgetDropsABox(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	c.Collected(box, at(30))
	exec(c, 11, 110, agentPID)
	c.Forget(box)
	if c.Covered(box, at(5)) {
		t.Error("coverage survived Forget")
	}
	// The pid table and the agent are gone too: nothing is claimed.
	if got := c.Resolve(box, exec(c, 40, 111, 110), at(40)); got != (Verdict{Attribution: unattrib}) {
		t.Errorf("after Forget = %+v", got)
	}
}

func TestTablesAreBounded(t *testing.T) {
	c := newBox()
	c.maxProcs, c.maxMarks = 4, 4
	for i := 0; i < 50; i++ {
		exec(c, 11+i, uint32(1000+i), agentPID)
		c.Hook(Mark{Container: box, At: at(11 + i), SessionID: "s1", PromptID: "p"})
	}
	b := c.boxes[box]
	if len(b.procs) > 4 || len(b.order) > 4 || len(b.marks) > 4 {
		t.Errorf("procs=%d order=%d marks=%d, want at most 4 each", len(b.procs), len(b.order), len(b.marks))
	}
	// The newest entries are the ones kept.
	if got := c.Resolve(box, c.LineageOf(box, 1049, 0), at(70)); got.Attribution != lineage || got.PromptID != "p" {
		t.Errorf("newest process = %+v", got)
	}
}
