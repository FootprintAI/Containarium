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
