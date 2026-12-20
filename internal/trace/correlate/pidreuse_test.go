package correlate

import "testing"

// Regressions for #4492: a process remembered with no start time (it exited
// before its start was read) must not pass its lineage to a later holder of
// its pid, while its own events, followed after it exited, keep it.

const (
	shortPID   = 110 // a short agent command, gone before its exec is followed
	shortStart = 40  // its real start, in ticks
	shortBound = 50  // the exec's stamp: an upper bound for its start
	reuseStart = 70  // a later holder of the pid, started after the bound
)

// shortCommand returns a correlator in which the agent ran a short command
// under prompt pA that had exited when its exec was followed, and the live
// tree it reads.
func shortCommand(t *testing.T) (*Correlator, fakeParents) {
	t.Helper()
	live := fakeParents{agentPID: {ppid: 1, start: 3}, sshPID: {ppid: 1, start: 4}}
	c := New(live)
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	l := c.Exec(Exec{Container: box, At: at(2), PID: shortPID, PPID: agentPID, StartBound: shortBound})
	if l.Tie != TieAgent {
		t.Fatalf("short command tie = %v, want TieAgent", l.Tie)
	}
	c.Hook(Mark{Container: box, At: at(5), SessionID: "s1", PromptID: "pB"})
	return c, live
}

func TestLaterHolderOfARememberedPIDWithNoStartIsNotTheAgent(t *testing.T) {
	cases := []struct {
		name   string
		reused map[uint32]liveProc // added to the live tree after the command exited
		ask    func(c *Correlator) Lineage
	}{
		{"file open by an SSH user's process on the pid",
			map[uint32]liveProc{shortPID: {ppid: sshPID, start: reuseStart}},
			func(c *Correlator) Lineage { return c.LineageOf(box, shortPID, reuseStart) }},
		{"file open by the later holder, gone before the lookup",
			nil,
			func(c *Correlator) Lineage { return c.LineageOf(box, shortPID, reuseStart) }},
		{"file open by a child of the later holder",
			map[uint32]liveProc{shortPID: {ppid: sshPID, start: reuseStart}, 111: {ppid: shortPID, start: reuseStart + 1}},
			func(c *Correlator) Lineage { return c.LineageOf(box, 111, reuseStart+1) }},
		{"exec under the later holder",
			map[uint32]liveProc{shortPID: {ppid: sshPID, start: reuseStart}},
			func(c *Correlator) Lineage {
				return c.Exec(Exec{Container: box, At: at(6), PID: 500, PPID: shortPID, Start: reuseStart + 1})
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, live := shortCommand(t)
			for pid, p := range tc.reused {
				live[pid] = p
			}
			l := tc.ask(c)
			if l.Tie == TieAgent {
				t.Fatalf("tie = TieAgent, want not the agent")
			}
			if got := c.Resolve(box, l, at(6)).Attribution; got == lineage {
				t.Fatalf("attribution = %v, must not be PROCESS_LINEAGE", got)
			}
		})
	}
}

// A later holder that the agent itself started is the agent's, but a new
// chain: it does not keep the short command's prompt.
func TestLaterHolderUnderTheAgentStartsANewChain(t *testing.T) {
	c, _ := shortCommand(t)
	l := c.Exec(Exec{Container: box, At: at(6), PID: shortPID, PPID: agentPID, Start: reuseStart})
	if got := c.Resolve(box, l, at(6)).PromptID; got != "pB" {
		t.Fatalf("reused pid prompt = %q, want pB", got)
	}
}

func TestShortAgentCommandKeepsItsLineageOnItsOwnOpens(t *testing.T) {
	cases := []struct {
		name string
		pid  uint32
		st   uint64
	}{
		{"its own file open", shortPID, shortStart},
		{"its own file open, start at the bound", shortPID, shortBound},
		{"its own file open, start not known", shortPID, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := shortCommand(t)
			l := c.LineageOf(box, tc.pid, tc.st)
			if l.Tie != TieAgent {
				t.Fatalf("tie = %v, want TieAgent", l.Tie)
			}
			v := c.Resolve(box, l, at(3))
			if v.Attribution != lineage || v.PromptID != "pA" {
				t.Fatalf("verdict = %+v, want PROCESS_LINEAGE with pA", v)
			}
		})
	}
}

// A child of the short command, followed after both exited, keeps the chain.
func TestChildOfAShortAgentCommandKeepsItsLineage(t *testing.T) {
	c, _ := shortCommand(t)
	l := c.Exec(Exec{Container: box, At: at(3), PID: 111, PPID: shortPID, StartBound: shortBound + 1})
	if l.Tie != TieAgent {
		t.Fatalf("child tie = %v, want TieAgent", l.Tie)
	}
	if got := c.LineageOf(box, 111, shortStart+1).Tie; got != TieAgent {
		t.Fatalf("child file open tie = %v, want TieAgent", got)
	}
}

func TestMayBeOne(t *testing.T) {
	cases := []struct {
		name                           string
		aStart, aBound, bStart, bBound uint64
		want                           bool
	}{
		{"both starts known, equal", 5, 0, 5, 0, true},
		{"both starts known, differ", 5, 9, 6, 9, false},
		{"nothing known", 0, 0, 0, 0, true},
		{"a known, before b's bound", 5, 0, 0, 9, true},
		{"a known, at b's bound", 9, 0, 0, 9, true},
		{"a known, after b's bound", 10, 0, 0, 9, false},
		{"b known, after a's bound", 0, 9, 10, 0, false},
		{"b known, a's bound not known", 0, 0, 10, 0, true},
		{"only bounds known", 0, 9, 0, 20, true},
	}
	for _, tc := range cases {
		if got := MayBeOne(tc.aStart, tc.aBound, tc.bStart, tc.bBound); got != tc.want {
			t.Errorf("%s: MayBeOne = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// An exec whose own start is not known is not the remembered process when
// that one started after the exec's bound (review of #4495).
func TestExecIsNotARememberedProcessThatStartedAfterItsBound(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	c.Exec(Exec{Container: box, At: at(2), PID: shortPID, PPID: agentPID, Start: reuseStart})
	c.Hook(Mark{Container: box, At: at(5), SessionID: "s1", PromptID: "pB"})
	l := c.Exec(Exec{Container: box, At: at(6), PID: shortPID, PPID: agentPID, StartBound: shortBound})
	if got := c.Resolve(box, l, at(6)).PromptID; got != "pB" {
		t.Fatalf("prompt = %q, want pB", got)
	}
}

// Started gives what is known of a remembered process's start, a re-exec
// keeping what an earlier exec of it had.
func TestStartedKeepsTheBoundAcrossAReExec(t *testing.T) {
	c, _ := shortCommand(t)
	c.Exec(Exec{Container: box, At: at(3), PID: shortPID, PPID: agentPID})
	if start, bound, ok := c.Started(box, shortPID); !ok || start != 0 || bound != shortBound {
		t.Fatalf("Started = %d, %d, %v; want 0, %d, true", start, bound, ok, shortBound)
	}
	if _, _, ok := c.Started(box, 999); ok {
		t.Fatalf("Started of an unknown pid is ok")
	}
}

// A child of the short command whose exec is followed after the command's pid
// was taken again is still the command's: the live holder started after the
// child's exec, so it is not the child's parent (review of #4495).
func TestChildFollowedAfterItsParentsPIDWasReusedKeepsTheChain(t *testing.T) {
	c, live := shortCommand(t)
	live[shortPID] = liveProc{ppid: sshPID, start: reuseStart}
	l := c.Exec(Exec{Container: box, At: at(3), PID: 111, PPID: shortPID, StartBound: shortBound + 1})
	if l.Tie != TieAgent {
		t.Fatalf("child tie = %v, want TieAgent", l.Tie)
	}
	if got := c.Resolve(box, l, at(6)).PromptID; got != "pA" {
		t.Fatalf("child prompt = %q, want pA", got)
	}
	// A child whose exec came after the later holder started is its child.
	l = c.Exec(Exec{Container: box, At: at(7), PID: 112, PPID: shortPID, StartBound: reuseStart + 5})
	if l.Tie == TieAgent {
		t.Fatalf("child of the later holder tie = TieAgent")
	}
}

// Two exited agent commands on one pid, neither start read: the second is
// taken as a re-exec of the first, and its own open must still find the
// agent's chain (review of #4495).
func TestAmbiguousReExecKeepsTheLaterCommandsOpens(t *testing.T) {
	c, _ := shortCommand(t)
	c.Exec(Exec{Container: box, At: at(6), PID: shortPID, PPID: agentPID, StartBound: reuseStart + 5})
	if got := c.LineageOf(box, shortPID, reuseStart).Tie; got != TieAgent {
		t.Fatalf("second command's open tie = %v, want TieAgent", got)
	}
}

// The walk keeps the exec's bound as it moves up: an ancestor started before
// its descendant, so a live holder of an ancestor's pid that started after
// the bound is a later holder, and the remembered ancestor is used. Here the
// intermediate parent's exec was not followed, and the short command's pid
// was taken again between reading the parent and reading the command
// (review of #4495).
func TestWalkKeepsTheBoundAboveAnUnseenParent(t *testing.T) {
	c, live := shortCommand(t)
	live[shortPID] = liveProc{ppid: sshPID, start: reuseStart}
	live[120] = liveProc{ppid: shortPID, start: shortStart + 1}
	l := c.Exec(Exec{Container: box, At: at(3), PID: 121, PPID: 120, StartBound: shortBound + 2})
	if l.Tie != TieAgent {
		t.Fatalf("grandchild tie = %v, want TieAgent", l.Tie)
	}
}
