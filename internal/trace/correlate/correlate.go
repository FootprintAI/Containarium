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
//     box's session id only so it shows up beside that session.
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

// Parents reads the live process tree in the host pid namespace. ok is false
// when the process is gone or cannot be read.
type Parents interface {
	Parent(pid uint32) (ppid uint32, ok bool)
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
	// Hook: the program is the managed guardrail hook binary, which only the
	// agent's client starts. Its parent is recorded as the agent.
	Hook bool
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
	LineageOf(container string, pid uint32) Lineage
	Covered(container string, at time.Time) bool
	Resolve(container string, l Lineage, at time.Time) Verdict
}

type proc struct {
	ppid uint32
	lin  Lineage
}

type boxState struct {
	agents    map[uint32]bool // client processes, by pid
	procs     map[uint32]proc
	order     []uint32 // procs in insertion order, for eviction
	marks     []Mark   // sorted by At
	collected time.Time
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
		b = &boxState{agents: map[uint32]bool{}, procs: map[uint32]proc{}}
		c.boxes[name] = b
	}
	return b
}

// Exec records a program start and returns the process's lineage.
func (c *Correlator) Exec(e Exec) Lineage {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.box(e.Container)
	if e.Hook {
		b.agents[e.PPID] = true
		return Lineage{Tie: TieAgent}
	}
	// A client does not start another program in its own process, so this
	// pid is no longer one: it was reused, or it never was the client.
	delete(b.agents, e.PID)

	var lin Lineage
	prev, seen := b.procs[e.PID]
	switch parent, parentSeen := b.procs[e.PPID]; {
	case b.agents[e.PPID]:
		lin = Lineage{Tie: TieAgent, Anchor: e.At}
	case parentSeen:
		lin = parent.lin
	case seen && prev.ppid == e.PPID:
		lin = prev.lin // the same process running another program
	default:
		lin = c.walk(b, e.PPID)
	}
	if !seen {
		b.order = append(b.order, e.PID)
		if len(b.order) > c.maxProcs {
			delete(b.procs, b.order[0])
			b.order = b.order[1:]
		}
	}
	b.procs[e.PID] = proc{ppid: e.PPID, lin: lin}
	return lin
}

// walk follows the live tree up from pid until it meets a process it knows.
// An agent met this way gives no anchor: the processes between were not seen
// starting, so when the chain began is not known.
func (c *Correlator) walk(b *boxState, pid uint32) Lineage {
	for i := 0; i < maxWalk; i++ {
		if pid <= 1 {
			return Lineage{Tie: TieNone}
		}
		if b.agents[pid] {
			return Lineage{Tie: TieAgent}
		}
		if p, ok := b.procs[pid]; ok {
			return p.lin
		}
		if c.parents == nil {
			break
		}
		next, ok := c.parents.Parent(pid)
		if !ok {
			break
		}
		pid = next
	}
	return Lineage{Tie: TieUnknown}
}

// LineageOf is the lineage of a process that some other event names, such as
// a file open. It records nothing.
func (c *Correlator) LineageOf(container string, pid uint32) Lineage {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.boxes[container]
	if b == nil {
		b = &boxState{}
	}
	return c.walk(b, pid)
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
	if len(b.marks) > c.maxMarks {
		b.marks = b.marks[len(b.marks)-c.maxMarks:]
	}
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
// so that Resolve will not change its answer for an event at that time.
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
		if then, ok := b.markAt(l.Anchor); ok {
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
