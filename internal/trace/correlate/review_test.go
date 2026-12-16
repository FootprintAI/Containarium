package correlate

import "testing"

// Regressions for the review findings on #4393.

func TestHookProcessIsRemembered(t *testing.T) {
	c := New(nil)
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	if got := c.LineageOf(box, 101, 0).Tie; got != TieAgent {
		t.Fatalf("hook process tie = %v, want TieAgent", got)
	}
}

func TestReExecDirectlyUnderTheAgentKeepsItsPrompt(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	c.Exec(Exec{Container: box, At: at(11), PID: 110, PPID: agentPID, Start: 5})
	c.Hook(Mark{Container: box, At: at(20), SessionID: "s1", PromptID: "pB"})
	l := c.Exec(Exec{Container: box, At: at(21), PID: 110, PPID: agentPID, Start: 5})
	if got := c.Resolve(box, l, at(21)).PromptID; got != "pA" {
		t.Fatalf("re-exec prompt = %q, want pA", got)
	}
	// Another process that got the same pid later is a new chain.
	l = c.Exec(Exec{Container: box, At: at(22), PID: 110, PPID: agentPID, Start: 9})
	if got := c.Resolve(box, l, at(22)).PromptID; got != "pB" {
		t.Fatalf("reused pid prompt = %q, want pB", got)
	}
}

func TestReExecDoesNotClaimAProcessStartedBeforeTheFirstHook(t *testing.T) {
	c := New(fakeParents{agentPID: {ppid: 1}})
	c.Exec(Exec{Container: box, At: at(0), PID: 110, PPID: agentPID, Start: 5})
	c.Exec(Exec{Container: box, At: at(1), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(2), SessionID: "s1", PromptID: "pA"})
	l := c.Exec(Exec{Container: box, At: at(3), PID: 110, PPID: agentPID, Start: 5})
	if l.Tie != TieNone {
		t.Fatalf("tie = %v, want TieNone", l.Tie)
	}
}

func TestEvictedMarksNeverMoveAProcessToALaterSession(t *testing.T) {
	c := newBox()
	c.maxMarks = 2
	c.Hook(Mark{Container: box, At: at(10), SessionID: "s1", PromptID: "pA"})
	l := exec(c, 11, 110, agentPID)
	for i := 0; i < 5; i++ {
		c.Hook(Mark{Container: box, At: at(20 + i), SessionID: "s2", PromptID: "pZ"})
	}
	got := c.Resolve(box, l, at(30))
	if got.SessionID != "s1" || got.PromptID != "pA" {
		t.Fatalf("after eviction = %+v, want s1/pA", got)
	}
	// A chain whose mark was lost with nothing keeping it is unknown.
	lost := Lineage{Tie: TieAgent, Anchor: at(12)}
	if got := c.Resolve(box, lost, at(30)); got.SessionID != "" || got.Attribution != unattrib {
		t.Fatalf("lost binding = %+v, want unattributed with no ids", got)
	}
}

func TestLineageOfIgnoresAPreviousHolderOfThePID(t *testing.T) {
	live := fakeParents{sshPID: {ppid: 1}}
	c := New(live)
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Exec(Exec{Container: box, At: at(1), PID: 110, PPID: agentPID, Start: 5})
	// pid 110 exits and an SSH user's fork gets it, with no exec of its own.
	live[110] = liveProc{ppid: sshPID, start: 9}
	if got := c.LineageOf(box, 110, 9).Tie; got != TieNone {
		t.Fatalf("reused pid tie = %v, want TieNone", got)
	}
	// The same through an ancestor lookup.
	live[111] = liveProc{ppid: 110, start: 12}
	if got := c.LineageOf(box, 111, 12).Tie; got != TieNone {
		t.Fatalf("child of reused pid tie = %v, want TieNone", got)
	}
}

func TestReusedAgentPIDIsNotTheAgent(t *testing.T) {
	live := fakeParents{agentPID: {ppid: 1, start: 3}}
	c := New(live)
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	live[agentPID] = liveProc{ppid: 1, start: 90} // the client exited; a new process has its pid
	live[500] = liveProc{ppid: agentPID, start: 91}
	if got := c.LineageOf(box, 500, 91).Tie; got != TieNone {
		t.Fatalf("tie = %v, want TieNone", got)
	}
}
