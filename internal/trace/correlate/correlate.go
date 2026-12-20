// Package correlate ties kernel-observed events in a box to the coding agent's
// session and prompt (#4383), for a box that runs one session at a time
// (decided on #4381: one-session mode only in Phase 1).
//
// A kernel event carries a host pid and a cgroup, never a session or prompt
// id. The ids come from the guardrail hook's rows, which a box user can forge,
// so every verdict here names its identity source as box-reported. What a
// verdict claims:
//
//   - PROCESS_LINEAGE: the process descends from the agent's client process.
//     That process is known from the kernel side: it is the parent of each
//     exec of the managed hook binary. The prompt is the one whose hook row
//     was the latest when the agent started the top of the process's chain,
//     and descendants inherit it, so a process that outlives its prompt stays
//     with it. With no such row, or when the start of the chain was not seen,
//     no prompt is given.
//   - UNATTRIBUTED: the process is known not to descend from the agent (an SSH
//     user's shell, a system service), or no session is known. It carries the
//     box's session id only so it shows up beside that session. A process
//     whose ancestry cannot be followed is known not to descend from the agent
//     when the kernel saw, at its exec, that its chain entered the box from the
//     host through an exec session the agent was not seen in (Exec.Entry,
//     #4418): the daemon's own commands in the box, an operator's exec.
//   - BOX_INFERRED: where the process came from is not known. It carries the
//     session only because the box runs one.
//
// DIRECT is never returned: only a hook row names its own session. TEMPORAL is
// never returned either: no event is given a prompt on timing alone.
//
// Hook rows reach the daemon later than kernel events do. Callers record a
// kernel event with Exec at once, keep it until Covered reports that the
// box's rows up to its time were collected, and only then call Resolve.
package correlate

import (
	"sort"
	"sync"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	defaultMaxProcs = 8192 // processes remembered per box
	defaultMaxMarks = 4096 // hook rows remembered per box
	maxWalk         = 64   // ancestors looked at for one process
)

// Parents reads the live process tree in the host pid namespace. start is the
// process's start time in ticks, 0 when not known: with the pid it names one
// process, since the kernel reuses pids. ok is false when the process is gone
// or cannot be read.
type Parents interface {
	Parent(pid uint32) (ppid uint32, start uint64, ok bool)
}

// Tie is what is known about a process's relation to the agent.
type Tie uint8

const (
	// TieUnknown: its ancestry could not be followed.
	TieUnknown Tie = iota
	// TieAgent: it is the agent's client process or descends from it.
	TieAgent
	// TieNone: its ancestry was followed to the top without meeting the agent.
	TieNone
)

// Lineage is a process's tie to the agent. Anchor is when the agent started
// the top of the process's chain; zero when that was not seen.
type Lineage struct {
	Tie    Tie
	Anchor time.Time
}

// Exec is one observed program start. Pids are in the host pid namespace.
type Exec struct {
	Container string
	At        time.Time
	PID, PPID uint32
	// Start is the process's start time in ticks, 0 when not known.
	Start uint64
	// StartBound is an upper bound for the process's start time in ticks,
	// taken when the exec was seen; 0 when not known. Where Start is not
	// known it tells a later holder of the pid, which started after it, from
	// this process (#4492).
	StartBound uint64
	// Hook: the program is the managed guardrail hook binary, which only the
	// agent's client starts. Its parent is recorded as the agent.
	Hook bool
	// Entry is the host pid of the process through which the program's chain
	// entered the box from the host, as the kernel read it at the exec: the
	// top of an exec session such as one of the daemon's own commands (#4418).
	// 0 when the chain began in the box or the kernel did not say.
	Entry uint32
}

// Mark is one collected hook row: at At, the box's session was SessionID and
// its open prompt PromptID.
type Mark struct {
	Container string
	At        time.Time
	SessionID string
	PromptID  string
}

// Verdict is what to write on a kernel event. Empty ids are not known.
type Verdict struct {
	SessionID      string
	PromptID       string
	Attribution    pb.TraceAttribution
	IdentitySource pb.TraceIdentitySource
}

// Resolver is the part an event source needs once its process's lineage is
// known. *Correlator satisfies it.
type Resolver interface {
	LineageOf(container string, pid uint32, start uint64) Lineage
	Covered(container string, at time.Time) bool
	Resolve(container string, l Lineage, at time.Time) Verdict
}

type proc struct {
	ppid  uint32
	start uint64
	bound uint64 // upper bound for start, used while start is 0; 0 when not known
	lin   Lineage
	// entryNone, when not 0, is the exec session from the host that lin, a
	// TieNone, rests on: no client was seen in it. Its ancestry was not
	// followed to the top, so the negative stops holding once a client is.
	entryNone uint32
}

// heldBy is what a walk's answer rests on, when it came from a remembered
// process.
type heldBy struct {
	entryNone uint32 // that process's entryNone
	// verified: the live process under that pid was read and is the one
	// remembered, so the answer is not an earlier holder's.
	verified bool
}

// may reports whether a process whose start time is start may be p.
func (p proc) may(start uint64) bool { return MayBeOne(p.start, p.bound, start, 0) }

// MayBeOne reports whether two processes that held one pid may be the same,
// from each one's start time and upper bound for it (all in ticks, 0 when not
// known). Known starts must be equal; a known start after the other's bound
// is a later holder of the pid (#4492); nothing known rules nothing out. A
// bound is stamped just after its exec, so only a holder that started in the
// moment between that exec and the stamp, after the first exited, would pass.
func MayBeOne(aStart, aBound, bStart, bBound uint64) bool {
	switch {
	case aStart != 0 && bStart != 0:
		return aStart == bStart
	case aStart != 0:
		return bBound == 0 || aStart <= bBound
	case bStart != 0:
		return aBound == 0 || bStart <= aBound
	}
	return true
}

// sameProcess reports whether two start times may belong to one process. An
// unknown one rules nothing out.
func sameProcess(a, b uint64) bool { return a == 0 || b == 0 || a == b }

type boxState struct {
	agents map[uint32]uint64 // client processes: pid -> start time
	procs  map[uint32]proc
	order  []uint32 // procs in insertion order, for eviction
	marks  []Mark   // sorted by At
	// pinned keeps, for a chain's anchor, the row that was open then, once
	// that row has been evicted from marks. dropped is set after any eviction.
	pinned    map[time.Time]Mark
	dropped   bool
	collected time.Time

	// agentEntries are the exec sessions from the host a client was seen in,
	// by Exec.Entry. entriesFull: there were more than are remembered, so no
	// entry is known not to be the agent's.
	agentEntries map[uint32]struct{}
	entriesFull  bool
}

// Correlator holds, per box, the processes seen starting and the hook rows
// collected. Safe for concurrent use.
type Correlator struct {
	parents            Parents
	maxProcs, maxMarks int

	mu    sync.Mutex
	boxes map[string]*boxState
}

// New returns a correlator. parents may be nil: a process whose parent was
// not seen starting is then of unknown ancestry.
func New(parents Parents) *Correlator {
	return &Correlator{parents: parents, maxProcs: defaultMaxProcs, maxMarks: defaultMaxMarks, boxes: map[string]*boxState{}}
}

func (c *Correlator) box(name string) *boxState {
	b := c.boxes[name]
	if b == nil {
		b = &boxState{agents: map[uint32]uint64{}, procs: map[uint32]proc{}, pinned: map[time.Time]Mark{}}
		c.boxes[name] = b
	}
	return b
}

// Exec records a program start and returns the process's lineage.
func (c *Correlator) Exec(e Exec) Lineage {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.box(e.Container)
	// A client does not start another program in its own process, so this
	// pid is no longer one: it was reused, or it never was the client.
	delete(b.agents, e.PID)

	var lin Lineage
	var from heldBy
	prev, seen := b.procs[e.PID]
	// The same process running another program keeps what it had, whether
	// that was the agent's chain or not.
	again := seen && prev.ppid == e.PPID && MayBeOne(prev.start, prev.bound, e.Start, e.StartBound)
	switch {
	case e.Hook:
		var agentStart uint64
		if c.parents != nil {
			_, agentStart, _ = c.parents.Parent(e.PPID)
		}
		b.agents[e.PPID] = agentStart
		b.noteAgentEntry(e.Entry, c.maxProcs)
		lin = Lineage{Tie: TieAgent}
	case again:
		lin, from = prev.lin, heldBy{entryNone: prev.entryNone, verified: true}
	default:
		// The parent was there at the exec, so it started before its stamp.
		switch c.agentTie(b, e.PPID, 0, e.StartBound) {
		case TieAgent:
			lin = Lineage{Tie: TieAgent, Anchor: e.At}
		case TieUnknown:
			// Not walked: the parent may be gone by the next read, which
			// would then match it to the client.
			lin = Lineage{Tie: TieUnknown}
		default:
			lin, from = c.walk(b, e.PPID, 0, e.StartBound)
			// An agent met further up is not this chain's start.
		}
	}
	var entryNone uint32
	if lin.Tie == TieNone && from.entryNone != 0 {
		// The negative rests on the session the remembered process began in,
		// not on its ancestry. It passes on within that session; to a child
		// that names no session, only from a parent known to be its own.
		if from.entryNone == e.Entry || (e.Entry == 0 && from.verified) {
			entryNone = from.entryNone
		} else {
			lin = Lineage{Tie: TieUnknown}
		}
	}
	if lin.Tie == TieUnknown && e.Entry != 0 && !b.agentEntered(e.Entry) {
		// Its ancestry is gone, but the kernel saw it begin in a session from
		// the host that no client was seen in, which no box process can join.
		lin, entryNone = Lineage{Tie: TieNone}, e.Entry
	}
	if !seen {
		b.order = append(b.order, e.PID)
		if len(b.order) > c.maxProcs {
			delete(b.procs, b.order[0])
			b.order = b.order[1:]
		}
	}
	start, bound := e.Start, e.StartBound
	if again {
		// The same process: keep what was read about its start before.
		if start == 0 {
			start = prev.start
		}
		// The newer bound, when there is one: with neither start known this
		// may be a later process on the pid, whose own events must still
		// match. The earlier bound only when this exec has none.
		if bound == 0 {
			bound = prev.bound
		}
	}
	b.procs[e.PID] = proc{ppid: e.PPID, start: start, bound: bound, lin: lin, entryNone: entryNone}
	return lin
}

// Started is what is known of the start of the process remembered under pid:
// its start time and an upper bound for it, in ticks, 0 when not known. A
// re-exec keeps what an earlier exec of the same process had. ok is false
// when nothing is remembered under pid.
func (c *Correlator) Started(container string, pid uint32) (start, bound uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[container]
	if b == nil {
		return 0, 0, false
	}
	p, ok := b.procs[pid]
	return p.start, p.bound, ok
}

// noteAgentEntry records that a client runs in the exec session entry, if
// any. Past limit sessions, none is trusted any more. A negative that rested
// on a session no longer trusted is lifted.
func (b *boxState) noteAgentEntry(entry uint32, limit int) {
	if entry == 0 || b.entriesFull {
		return
	}
	if _, ok := b.agentEntries[entry]; ok {
		return
	}
	if b.agentEntries == nil {
		b.agentEntries = map[uint32]struct{}{}
	}
	b.agentEntries[entry] = struct{}{}
	if len(b.agentEntries) > limit {
		b.agentEntries, b.entriesFull = nil, true
	}
	for pid, p := range b.procs {
		if p.entryNone != 0 && (b.entriesFull || p.entryNone == entry) {
			p.lin, p.entryNone = Lineage{Tie: TieUnknown}, 0
			b.procs[pid] = p
		}
	}
}

// agentEntered reports whether a client may run in the exec session entry.
func (b *boxState) agentEntered(entry uint32) bool {
	_, ok := b.agentEntries[entry]
	return ok || b.entriesFull
}

// agentTie reports whether pid is still the client process recorded under it:
// TieAgent when it is, TieNone when it is not, and TieUnknown when a client
// recorded with no start time cannot be told from a later holder of its pid
// (#4412). start is pid's start time when the caller has it, else 0; the live
// one is used when the caller's is not known. bound is an upper bound for
// pid's start, else 0: a live process that started after it is a later
// holder of the pid and is not read.
func (c *Correlator) agentTie(b *boxState, pid uint32, start, bound uint64) Tie {
	recorded, ok := b.agents[pid]
	if !ok {
		return TieNone
	}
	if c.parents != nil {
		if _, live, ok := c.parents.Parent(pid); ok && (bound == 0 || live <= bound) {
			if !sameProcess(recorded, live) {
				delete(b.agents, pid)
				return TieNone
			}
			if start == 0 {
				start = live
			}
		}
	}
	switch {
	case start == 0 && bound != 0 && recorded > bound:
		return TieNone // the client started after the process asked about
	case start == 0:
		return TieAgent // nothing tells them apart; the pid is the client's
	case recorded == 0:
		return TieUnknown
	case recorded != start:
		return TieNone // an earlier or later holder of the pid
	}
	return TieAgent
}

// walk follows the tree up from pid until it meets a process it knows. What
// is remembered under a pid is used only while the live process there, if it
// can be read, is the same one. An agent met this way gives no anchor: the
// processes between were not seen starting, so when the chain began is not
// known. start is pid's start time when the caller has it, else 0; bound is
// an upper bound for it, else 0. A live process at pid, or at any ancestor
// the walk moves to, that started after the bound is a later holder of the
// pid: pid is then taken as gone, as when an exec's parent exited and its pid
// was reused before the exec was followed. from is what the answer rests on when a remembered process gave it.
func (c *Correlator) walk(b *boxState, pid uint32, start, bound uint64) (lin Lineage, from heldBy) {
	for i := 0; i < maxWalk; i++ {
		if pid <= 1 {
			return Lineage{Tie: TieNone}, heldBy{}
		}
		var next uint32
		var live uint64
		var alive bool
		if c.parents != nil {
			next, live, alive = c.parents.Parent(pid)
		}
		if alive && bound != 0 && live > bound {
			alive = false
		}
		if alive && !sameProcess(start, live) {
			break // not the process that was asked about
		}
		// The start just read, so that a process that exits before the next
		// read is still compared by it.
		seen := start
		if seen == 0 && alive {
			seen = live
		}
		switch c.agentTie(b, pid, seen, bound) {
		case TieAgent:
			return Lineage{Tie: TieAgent}, heldBy{}
		case TieUnknown:
			return Lineage{Tie: TieUnknown}, heldBy{}
		}
		p, known := b.procs[pid]
		if known && MayBeOne(p.start, p.bound, start, bound) && (!alive || p.may(live)) {
			return p.lin, heldBy{entryNone: p.entryNone, verified: alive && p.start != 0 && live != 0}
		}
		if !alive {
			break
		}
		// The bound holds for the parent too: it started before its child.
		pid, start = next, 0
	}
	return Lineage{Tie: TieUnknown}, heldBy{}
}

// LineageOf is the lineage of a process that some other event names, such as
// a file open. start is that process's start time, which tells it from an
// earlier holder of the pid. It records nothing about the process.
func (c *Correlator) LineageOf(container string, pid uint32, start uint64) Lineage {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[container]
	if b == nil {
		b = &boxState{}
	}
	lin, _ := c.walk(b, pid, start, 0)
	return lin
}

// Hook records a collected hook row. A row with no session is ignored.
func (c *Correlator) Hook(m Mark) {
	if m.SessionID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.box(m.Container)
	i := sort.Search(len(b.marks), func(i int) bool { return b.marks[i].At.After(m.At) })
	b.marks = append(b.marks, Mark{})
	copy(b.marks[i+1:], b.marks[i:])
	b.marks[i] = m
	for len(b.marks) > c.maxMarks {
		b.evictOldestMark()
	}
	if len(b.pinned) > c.maxProcs {
		b.prunePinned()
	}
}

// evictOldestMark drops the oldest row, first keeping it for every remembered
// chain that began while it was the open one.
func (b *boxState) evictOldestMark() {
	old, next := b.marks[0], b.marks[1:]
	for _, p := range b.procs {
		a := p.lin.Anchor
		if a.IsZero() || a.Before(old.At) || (len(next) > 0 && !a.Before(next[0].At)) {
			continue
		}
		if kept, ok := b.pinned[a]; !ok || kept.At.Before(old.At) {
			b.pinned[a] = old
		}
	}
	b.marks, b.dropped = next, true
}

// prunePinned forgets rows no remembered process needs.
func (b *boxState) prunePinned() {
	live := make(map[time.Time]Mark, len(b.procs))
	for _, p := range b.procs {
		if m, ok := b.pinned[p.lin.Anchor]; ok {
			live[p.lin.Anchor] = m
		}
	}
	b.pinned = live
}

// openAt is the row that was open at a chain's anchor. lost is true when it
// may have been evicted with nothing keeping it.
func (b *boxState) openAt(anchor time.Time) (m Mark, ok, lost bool) {
	if m, ok := b.markAt(anchor); ok {
		return m, true, false
	}
	if m, ok := b.pinned[anchor]; ok {
		return m, true, false
	}
	return Mark{}, false, b.dropped
}

// Collected records that the box's hook rows written up to through have been
// handed to Hook.
func (c *Correlator) Collected(container string, through time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.box(container); through.After(b.collected) {
		b.collected = through
	}
}

// Covered reports whether the box's hook rows up to at have been collected,
// so that no later row will change Resolve's answer for an event at that
// time. Only the bound on remembered rows can, and then only to unattributed.
func (c *Correlator) Covered(container string, at time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[container]
	return b != nil && !b.collected.Before(at)
}

// markAt is the latest hook row at or before t.
func (b *boxState) markAt(t time.Time) (Mark, bool) {
	i := sort.Search(len(b.marks), func(i int) bool { return b.marks[i].At.After(t) })
	if i == 0 {
		return Mark{}, false
	}
	return b.marks[i-1], true
}

// Resolve gives the verdict for an event at time at from a process with
// lineage l.
func (c *Correlator) Resolve(container string, l Lineage, at time.Time) Verdict {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[container]
	if b == nil {
		return Verdict{Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED}
	}
	now, ok := b.markAt(at)
	if !ok {
		return Verdict{Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED}
	}
	v := Verdict{SessionID: now.SessionID, IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED}
	switch l.Tie {
	case TieAgent:
		v.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
		if l.Anchor.IsZero() {
			break
		}
		// The session and prompt open when the chain began, not the ones open now.
		then, ok, lost := b.openAt(l.Anchor)
		if lost {
			// Reporting the current session would move the process into it.
			return Verdict{Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED}
		}
		if ok {
			v.SessionID, v.PromptID = then.SessionID, then.PromptID
		}
	case TieNone:
		v.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
	default:
		v.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED
	}
	return v
}

// Forget drops everything known about a box, for one that stopped or left
// one-session mode.
func (c *Correlator) Forget(container string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.boxes, container)
}
