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

// Regressions for #4412: a client recorded with no start time (its parent
// could not be read when the hook ran) must not match a later process that
// reuses its pid once that process's start time is known.

func TestReusedPIDOfAClientWithNoStartIsNotTheAgent(t *testing.T) {
	cases := []struct {
		name string
		live fakeParents // the tree after the client exited; nil: unreadable
		pid  uint32
		st   uint64
		want Tie
	}{
		{"file open by the reused pid, live ancestry readable",
			fakeParents{sshPID: {ppid: 1}, agentPID: {ppid: sshPID, start: 90}}, agentPID, 90, TieUnknown},
		{"file open by the reused pid, nothing readable",
			nil, agentPID, 90, TieUnknown},
		{"file open by a child of the reused pid",
			fakeParents{sshPID: {ppid: 1}, agentPID: {ppid: sshPID, start: 90}, 500: {ppid: agentPID, start: 91}}, 500, 91, TieUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			live := fakeParents{} // the client is not readable when its hook runs
			c := New(live)
			c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
			c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
			for pid, p := range tc.live {
				live[pid] = p
			}
			l := c.LineageOf(box, tc.pid, tc.st)
			if l.Tie != tc.want {
				t.Fatalf("tie = %v, want %v", l.Tie, tc.want)
			}
			if got := c.Resolve(box, l, at(2)).Attribution; got == lineage {
				t.Fatalf("attribution = %v, must not be PROCESS_LINEAGE", got)
			}
		})
	}
}

func TestExecUnderAReusedPIDOfAClientWithNoStartIsNotTheAgent(t *testing.T) {
	live := fakeParents{}
	c := New(live)
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	live[sshPID] = liveProc{ppid: 1}
	live[agentPID] = liveProc{ppid: sshPID, start: 90} // an SSH user's shell got the pid
	l := c.Exec(Exec{Container: box, At: at(2), PID: 500, PPID: agentPID, Start: 91})
	if l.Tie == TieAgent {
		t.Fatalf("tie = TieAgent, want not the agent")
	}
}

// The client itself, when its start time is not known on either side, still
// matches: the fix does not drop a client whose start was never readable.
func TestClientWithNoStartStillMatchesWhenNothingIsKnown(t *testing.T) {
	c := New(fakeParents{})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	if got := c.LineageOf(box, agentPID, 0).Tie; got != TieAgent {
		t.Fatalf("tie = %v, want TieAgent", got)
	}
	if got := exec(c, 1, 110, agentPID).Tie; got != TieAgent {
		t.Fatalf("child exec tie = %v, want TieAgent", got)
	}
}

// vanishingParents reads the process tree like fakeParents, except that pid
// exits after it has been read once, as between two reads of /proc.
type vanishingParents struct {
	fakeParents
	pid  uint32
	read bool
}

func (v *vanishingParents) Parent(pid uint32) (uint32, uint64, bool) {
	if pid == v.pid {
		if v.read {
			return 0, 0, false
		}
		v.read = true
	}
	return v.fakeParents.Parent(pid)
}

// Once a read has shown that the pid's start cannot be matched to the client,
// its exit before the next read does not make it the client again (#4412).
func TestReusedPIDThatExitsMidWalkIsNotTheAgent(t *testing.T) {
	cases := map[string]func(c *Correlator) Lineage{
		"exec under it": func(c *Correlator) Lineage {
			return c.Exec(Exec{Container: box, At: at(2), PID: 500, PPID: agentPID, Start: 91})
		},
		"file open by child": func(c *Correlator) Lineage { return c.LineageOf(box, 500, 91) },
	}
	for name, lineageOf := range cases {
		t.Run(name, func(t *testing.T) {
			live := &vanishingParents{fakeParents: fakeParents{}}
			c := New(live)
			c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
			live.fakeParents[agentPID] = liveProc{ppid: sshPID, start: 90}
			live.fakeParents[500] = liveProc{ppid: agentPID, start: 91}
			live.pid = agentPID
			if got := lineageOf(c).Tie; got != TieUnknown {
				t.Fatalf("tie = %v, want TieUnknown", got)
			}
		})
	}
}
