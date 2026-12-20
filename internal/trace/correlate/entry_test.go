package correlate

import "testing"

// #4418: the daemon's own commands in a box (its exec rounds through Incus)
// are filed UNATTRIBUTED from the kernel's record of where their chain entered
// the box, even when every parent exited before the ancestry walk.

const (
	daemonEntry = 900 // host pid of the top of one of the daemon's exec rounds
	agentEntry  = 950 // host pid of the top of an exec session the agent runs in
)

// One exec round, as the daemon's trace collector runs it: timeout, its sh,
// a subshell (forked, never exec'd) running getent, and runuser. The live tree
// is empty: every process has exited by the time its record is followed.
func execRound(c *Correlator, entry uint32) []Lineage {
	ex := func(sec int, pid, ppid uint32) Lineage {
		return c.Exec(Exec{Container: box, At: at(sec), PID: pid, PPID: ppid, Entry: entry})
	}
	return []Lineage{
		ex(10, daemonEntry, 880), // timeout, started by the Incus exec helper
		ex(10, 901, daemonEntry), // sh -c ...
		ex(11, 903, 902),         // getent: its parent, a subshell, never exec'd and is gone
		ex(11, 901, daemonEntry), // exec runuser -u <user> -- sh -c ...
		ex(11, 904, 901),         // the user's sh
		ex(12, 905, 904),         // flock, mv, wc, head
	}
}

func TestDaemonExecRoundWhoseParentsExitedIsUnattributed(t *testing.T) {
	c := New(fakeParents{})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	for i, l := range execRound(c, daemonEntry) {
		if l.Tie != TieNone {
			t.Errorf("exec %d: tie = %v, want TieNone", i, l.Tie)
		}
		v := c.Resolve(box, l, at(12))
		if v.Attribution != unattrib || v.PromptID != "" || v.SessionID != "s1" {
			t.Errorf("exec %d: verdict = %+v, want UNATTRIBUTED beside s1 with no prompt", i, v)
		}
	}
}

// The same commands started inside the box (same pids, same tree, same
// command lines) carry no entry: they stay as they are today.
func TestSameCommandsStartedInTheBoxStayBoxInferred(t *testing.T) {
	c := New(fakeParents{})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	got := execRound(c, 0)
	for _, i := range []int{0, 1, 2} {
		if got[i].Tie != TieUnknown {
			t.Errorf("exec %d: tie = %v, want TieUnknown", i, got[i].Tie)
		}
		if a := c.Resolve(box, got[i], at(12)).Attribution; a != boxInferred {
			t.Errorf("exec %d: attribution = %v, want BOX_INFERRED", i, a)
		}
	}
}

// An entry never overrides what the walk knows: a process of the agent's
// chain stays the agent's, and a known non-agent stays so.
func TestEntryDoesNotOverrideAKnownLineage(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	l := c.Exec(Exec{Container: box, At: at(2), PID: 110, PPID: agentPID, Entry: daemonEntry})
	if l.Tie != TieAgent {
		t.Fatalf("child of the agent with an entry: tie = %v, want TieAgent", l.Tie)
	}
	l = c.Exec(Exec{Container: box, At: at(3), PID: 111, PPID: 110, Entry: daemonEntry})
	if l.Tie != TieAgent {
		t.Fatalf("grandchild of the agent with an entry: tie = %v, want TieAgent", l.Tie)
	}
}

// An agent run through an exec session from the host (for example
// `incus exec <box> -- claude`) shares its entry with its own children. A
// process of that session whose ancestry cannot be followed is not called
// the agent's, but not "not the agent's" either: it stays BOX_INFERRED.
func TestEntryOfTheAgentsOwnSessionIsNotUnattributed(t *testing.T) {
	c := New(fakeParents{})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true, Entry: agentEntry})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	l := c.Exec(Exec{Container: box, At: at(2), PID: 120, PPID: 119, Entry: agentEntry}) // 119 forked, gone
	if l.Tie != TieUnknown {
		t.Fatalf("tie = %v, want TieUnknown", l.Tie)
	}
	// Another session from the host is still recognised.
	if l := c.Exec(Exec{Container: box, At: at(3), PID: 130, PPID: 129, Entry: daemonEntry}); l.Tie != TieNone {
		t.Fatalf("other session: tie = %v, want TieNone", l.Tie)
	}
}

// Past the bound on remembered agent entries, no entry is trusted: an entry
// that may be the agent's is never filed as not the agent's.
func TestAgentEntriesOverTheBoundTrustNoEntry(t *testing.T) {
	c := New(fakeParents{})
	c.maxProcs = 2
	for i := uint32(0); i < 3; i++ {
		c.Exec(Exec{Container: box, At: at(0), PID: 101 + i, PPID: agentPID, Hook: true, Entry: agentEntry + i})
	}
	if l := c.Exec(Exec{Container: box, At: at(1), PID: 130, PPID: 129, Entry: daemonEntry}); l.Tie != TieUnknown {
		t.Fatalf("tie = %v, want TieUnknown", l.Tie)
	}
}

// A negative that rests on an entry no client was seen in stops holding once
// a client is seen there: the process, and a child that inherits from it, is
// then BOX_INFERRED, as in the order where the hook came first.
func TestEntryNegativeLiftedWhenAClientIsSeenInIt(t *testing.T) {
	c := New(fakeParents{120: {ppid: 119}})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	if l := c.Exec(Exec{Container: box, At: at(2), PID: 120, PPID: 119, Entry: agentEntry}); l.Tie != TieNone {
		t.Fatalf("before the hook: tie = %v, want TieNone", l.Tie)
	}
	c.Exec(Exec{Container: box, At: at(3), PID: 101, PPID: agentPID, Hook: true, Entry: agentEntry})
	if l := c.LineageOf(box, 120, 0); l.Tie != TieUnknown {
		t.Errorf("after the hook: lineage of 120 = %v, want TieUnknown", l.Tie)
	}
	l := c.Exec(Exec{Container: box, At: at(4), PID: 121, PPID: 120, Entry: agentEntry})
	if l.Tie != TieUnknown {
		t.Errorf("child: tie = %v, want TieUnknown", l.Tie)
	}
	if a := c.Resolve(box, l, at(4)).Attribution; a != boxInferred {
		t.Errorf("child: attribution = %v, want BOX_INFERRED", a)
	}
}

// Past the bound on agent entries no entry is trusted, so no negative that
// rests on one still holds.
func TestEntryNegativeLiftedPastTheBound(t *testing.T) {
	c := New(fakeParents{})
	c.maxProcs = 2
	if l := c.Exec(Exec{Container: box, At: at(1), PID: 130, PPID: 129, Entry: daemonEntry}); l.Tie != TieNone {
		t.Fatalf("tie = %v, want TieNone", l.Tie)
	}
	// One hook pid, so that 130 stays within the bound on processes.
	for i := uint32(0); i < 3; i++ {
		c.Exec(Exec{Container: box, At: at(2), PID: 101, PPID: agentPID, Hook: true, Entry: agentEntry + i})
	}
	if l := c.LineageOf(box, 130, 0); l.Tie != TieUnknown {
		t.Errorf("lineage of 130 = %v, want TieUnknown", l.Tie)
	}
}

// A negative found by following the ancestry does not rest on an entry and is
// kept when a client is later seen in the process's entry.
func TestAncestryNegativeKeptWhenAClientIsSeenInItsEntry(t *testing.T) {
	c := newBox()
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	if l := c.Exec(Exec{Container: box, At: at(2), PID: 200, PPID: sshPID, Entry: agentEntry}); l.Tie != TieNone {
		t.Fatalf("tie = %v, want TieNone", l.Tie)
	}
	c.Exec(Exec{Container: box, At: at(3), PID: 102, PPID: agentPID, Hook: true, Entry: agentEntry})
	if l := c.LineageOf(box, 200, 0); l.Tie != TieNone {
		t.Errorf("lineage of 200 = %v, want TieNone", l.Tie)
	}
}

// A daemon exec's pid is reused by a process that forks and exits without an
// exec. Its child cannot inherit the old holder's entry negative when the
// child's own entry says otherwise, or says nothing; a child of the same
// session still does after its parent exited.
func TestEntryNegativeNotInheritedAcrossPidReuse(t *testing.T) {
	c := New(fakeParents{})
	c.Exec(Exec{Container: box, At: at(0), PID: 101, PPID: agentPID, Hook: true, Entry: agentEntry})
	c.Hook(Mark{Container: box, At: at(1), SessionID: "s1", PromptID: "pA"})
	if l := c.Exec(Exec{Container: box, At: at(2), PID: daemonEntry, PPID: 880, Entry: daemonEntry}); l.Tie != TieNone {
		t.Fatalf("daemon exec: tie = %v, want TieNone", l.Tie)
	}
	cases := []struct {
		name  string
		pid   uint32
		entry uint32
		want  Tie
	}{
		{"child in the agent's session", 960, agentEntry, TieUnknown},
		{"child begun in the box", 961, 0, TieUnknown},
		{"child of the same session", 962, daemonEntry, TieNone},
	}
	for _, tc := range cases {
		l := c.Exec(Exec{Container: box, At: at(3), PID: tc.pid, PPID: daemonEntry, Entry: tc.entry})
		if l.Tie != tc.want {
			t.Errorf("%s: tie = %v, want %v", tc.name, l.Tie, tc.want)
		}
	}
}
