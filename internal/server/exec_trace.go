package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/trace"
	"github.com/footprintai/containarium/internal/trace/correlate"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Exec events in the agent task trace (#4383). For a box in one-session mode
// every exec the exec watcher sees is filed in the trace store as a
// PROCESS_EXEC event, tied to the session and prompt by correlate. A box not
// in that mode costs one map lookup per exec and nothing else.
//
// The kernel record arrives at once; the hook rows that say which prompt was
// open arrive with the collector's next round. So an event waits until the
// box's rows up to its time were collected. Everything here is bounded, and
// what a bound cuts is said on the trace itself:
//
//   - An event that waited execTraceMaxHold, or whose time has hook rows known
//     to be missing, is filed with no prompt, as BOX_INFERRED where it was
//     PROCESS_LINEAGE, and incomplete: the prompt cannot be told.
//   - A box files at most execTraceAgentPerMinute events tied to the agent and
//     execTraceOtherPerMinute others a minute, and has at most
//     execTraceMaxPending waiting. An exec over a bound is still followed, so
//     later processes keep their lineage, but it is not filed. It is counted
//     (Stats), logged, noted as a box loss (a box gap with the count, #4385),
//     and the next event filed for the box is incomplete.
//   - The same goes for records the kernel ring or this recorder's queue
//     dropped, for every box.
const (
	execTraceMaxHold        = 3 * time.Minute // six collection rounds
	execTraceAgentPerMinute = 600
	execTraceOtherPerMinute = 300
	execTraceMaxPending     = 4096 // per box
	execTraceQueue          = 4096
	execTraceFlushInterval  = 5 * time.Second
	execTraceInsertBatch    = 500
	// execTraceOutboxMax bounds the events kept while the store is failing;
	// past it the oldest are dropped and counted.
	execTraceOutboxMax = 16384
	// execTraceLeaveGrace is how long a box that left one-session mode (or
	// stopped) is still answered for, so the file-open records pending for
	// it when it left, which close a merge window after their first open,
	// keep their session. It is also how long the lineage taken at an open
	// is kept after the process's last open.
	execTraceLeaveGrace = trace.FileOpenWindow + 3*workspaceFlushInterval
	// execTraceMaxOpeners bounds the processes whose open-time lineage is kept
	// per box; past it an open's lineage is looked up when its record closes.
	execTraceMaxOpeners = 8192
)

// procParents reads the process tree from /proc, in the daemon's (the host's)
// pid namespace.
type procParents struct{ root string }

// Parent implements correlate.Parents.
func (p procParents) Parent(pid uint32) (ppid uint32, start uint64, ok bool) {
	// #nosec G304 -- root is a constant (or a test fixture) and pid an integer.
	raw, err := os.ReadFile(filepath.Join(p.root, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, 0, false
	}
	ticks, err := parseProcStatStartTime(raw)
	if err != nil {
		return 0, 0, false
	}
	// Field 4, the second after the comm's closing parenthesis.
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	parent, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(parent), uint64(ticks), true // #nosec G115 -- parsed as 32 bits
}

// ExecTraceStats is what the recorder did for one box since the daemon
// started or the box entered one-session mode. In memory only.
type ExecTraceStats struct {
	Stored   uint64 // events handed to the store
	OverRate uint64 // execs not filed: over the per-minute bound
	Overflow uint64 // execs not filed: too many were waiting
	NoPrompt uint64 // events filed with no prompt: hook rows late or lost
}

type pendingExec struct {
	rec        ExecEventRecord
	start      uint64
	seq        uint64
	lin        correlate.Lineage
	incomplete bool
}

type execTraceBox struct {
	pending []pendingExec
	// lostThrough: hook rows stamped up to here are known to be missing.
	lostThrough time.Time
	// gap: execs went unfiled since the last event accepted.
	gap                  bool
	window               time.Time
	agentRows, otherRows int
	stats, logged        ExecTraceStats
	// opens: the lineage of each process that opened a watched file, taken
	// when it opened it, and again each time it started a program since.
	opens map[uint32][]openLineage
	// left: when the box left the mode; zero while it is followed.
	left time.Time
}

// openLineage is a process's lineage from at on. start names the process.
type openLineage struct {
	start    uint64
	bound    uint64 // upper bound for start, while start is 0; 0 when not known
	at       time.Time
	lin      correlate.Lineage
	lastOpen time.Time
}

// ExecTraceRecorder files the exec events of one-session boxes in the trace
// store. The exec watcher feeds it kernel records (Offer) and the boxes to
// follow (SetBoxes); the hook trace collector feeds it hook rows
// (guardraildropin.TraceMarks).
type ExecTraceRecorder struct {
	sink       traceInserter
	corr       *correlate.Correlator
	parents    correlate.Parents
	now        func() time.Time
	maxPending int
	ringLost   func() int64 // the kernel's dropped-record count; nil before the watcher is set
	// losses is where records dropped for a known box are noted, to be
	// stored as box gaps (#4385); nil until SetBoxLosses.
	losses atomic.Pointer[boxLossNoter]

	enabled      atomic.Pointer[map[string]struct{}]
	queue        chan ExecEventRecord
	queueDropped atomic.Uint64
	// intake counts the records offered and not yet followed (queued, or
	// in observe); intakeLow is no later than the oldest of them. Records
	// are stamped in time order by one consumer, and the queue keeps that
	// order. Guarded by intakeMu.
	intakeMu  sync.Mutex
	intake    int
	intakeLow time.Time

	mu    sync.Mutex
	boxes map[string]*execTraceBox
	// leaving: boxes that left the mode within execTraceLeaveGrace. They are
	// answered for by AttributeOpen only; their correlation is kept until
	// the grace ends.
	leaving map[string]*execTraceBox
	outbox  []*pb.TraceEvent // resolved, not yet stored
	sending []*pb.TraceEvent // taken from the outbox by a flush that is storing them
	seq     uint64
	missed  uint64 // ringLost + queueDropped when last looked at
	// outboxDropped counts events dropped because the store kept failing.
	outboxDropped uint64

	flushMu  sync.Mutex
	stopOnce sync.Once
	stopCh   chan struct{}
	done     chan struct{}
}

// NewExecTraceRecorder returns a recorder that follows no box yet.
func NewExecTraceRecorder(sink traceInserter, parents correlate.Parents) *ExecTraceRecorder {
	return &ExecTraceRecorder{
		sink: sink, corr: correlate.New(parents), parents: parents, now: time.Now, maxPending: execTraceMaxPending,
		queue: make(chan ExecEventRecord, execTraceQueue), boxes: map[string]*execTraceBox{}, leaving: map[string]*execTraceBox{},
		stopCh: make(chan struct{}), done: make(chan struct{}),
	}
}

// boxLossNoter notes records the daemon dropped for a box; *trace.BoxLosses
// implements it. Note returns false when the loss cannot be recorded.
type boxLossNoter interface {
	Note(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time) bool
}

var processSource = []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS}

// SetBoxLosses makes the recorder note what it drops for a box as box gaps.
func (r *ExecTraceRecorder) SetBoxLosses(l boxLossNoter) {
	if l == nil {
		r.losses.Store(nil)
		return
	}
	r.losses.Store(&l)
}

// noteLoss notes n records of box dropped over [from, to] for reason. A loss
// that cannot be noted is logged: the next event's incomplete mark, and the
// counters, still say it.
func (r *ExecTraceRecorder) noteLoss(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time) {
	if p := r.losses.Load(); p != nil && (*p).Note(box, reason, sources, n, from, to) {
		return
	}
	log.Printf("[exec-trace] %q: %d records dropped (%v) not recorded as a trace gap", box, n, reason)
}

// SetTraceRecorder makes the watcher feed r. Call it before Start.
func (w *ExecWatcher) SetTraceRecorder(r *ExecTraceRecorder) {
	r.ringLost = w.Lost
	w.mu.Lock()
	w.trace = r
	w.mu.Unlock()
}

// SetBoxes says which boxes to follow: the running ones in one-session mode
// with the hook on. What a box that left had waiting is filed as it stands;
// the box is forgotten after execTraceLeaveGrace, and until then answers only
// for the file-open records pending when it left. A box that comes back
// within the grace starts afresh.
func (r *ExecTraceRecorder) SetBoxes(containers []incus.ContainerInfo) {
	want := make(map[string]struct{})
	for _, c := range containers {
		if c.TraceMode == incus.TraceModeOneSession && c.GuardrailHook == incus.GuardrailHookOn && strings.EqualFold(c.State, "running") {
			want[c.Name] = struct{}{}
		}
	}
	r.enabled.Store(&want)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for name, b := range r.boxes {
		if _, ok := want[name]; !ok {
			r.settleLocked(name, b, now, true)
			delete(r.boxes, name)
			b.left = now
			r.leaving[name] = b
		}
	}
	for name := range want {
		if r.boxes[name] != nil {
			continue
		}
		if r.leaving[name] != nil {
			delete(r.leaving, name)
			r.corr.Forget(name)
		}
		r.boxes[name] = &execTraceBox{}
	}
}

// forgetLeftLocked forgets the boxes whose grace ended, and the open-time
// lineages no pending record can still need. Callers hold r.mu.
func (r *ExecTraceRecorder) forgetLeftLocked(now time.Time) {
	for name, b := range r.leaving {
		if now.Sub(b.left) >= execTraceLeaveGrace {
			delete(r.leaving, name)
			r.corr.Forget(name)
		}
	}
	for _, b := range r.boxes {
		b.pruneOpens(now)
	}
}

// pruneOpens drops the lineages of processes that have not opened a watched
// file for execTraceLeaveGrace, and the ones superseded that long ago: every
// record that could name them has closed and been attributed.
func (b *execTraceBox) pruneOpens(now time.Time) {
	horizon := now.Add(-execTraceLeaveGrace)
	for pid, ls := range b.opens {
		kept := ls[:0]
		for i, l := range ls {
			if l.lastOpen.Before(horizon) {
				continue
			}
			if next := laterOf(ls, i); next != nil && !next.at.After(horizon) {
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) == 0 {
			delete(b.opens, pid)
		} else {
			b.opens[pid] = kept
		}
	}
}

// laterOf is the next lineage of the same process after ls[i], if any.
func laterOf(ls []openLineage, i int) *openLineage {
	for j := i + 1; j < len(ls); j++ {
		if ls[j].names(ls[i].start, ls[i].bound) {
			return &ls[j]
		}
	}
	return nil
}

// names reports whether l may be the lineage of the process with this start
// time and upper bound for it (0 when not known).
func (l openLineage) names(start, bound uint64) bool {
	return correlate.MayBeOne(l.start, l.bound, start, bound)
}

func (r *ExecTraceRecorder) follows(container string) bool {
	m := r.enabled.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[container]
	return ok
}

// Offer takes one kernel record from the ring consumer. It never blocks: with
// the queue full the record is dropped and counted.
func (r *ExecTraceRecorder) Offer(rec ExecEventRecord) {
	if !r.follows(rec.Container) {
		return
	}
	r.intakeMu.Lock()
	r.intake++
	if r.intake == 1 {
		r.intakeLow = rec.At
	}
	r.intakeMu.Unlock()
	select {
	case r.queue <- rec:
	default:
		r.intakeDone()
		r.queueDropped.Add(1)
		r.noteLoss(rec.Container, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, processSource, 1, rec.At, rec.At)
	}
}

// Hook implements guardraildropin.TraceMarks.
func (r *ExecTraceRecorder) Hook(m correlate.Mark) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.boxes[m.Container] != nil {
		r.corr.Hook(m)
	}
}

// Collected implements guardraildropin.TraceMarks.
func (r *ExecTraceRecorder) Collected(container string, through time.Time, lost bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boxes[container]
	if b == nil {
		return
	}
	r.corr.Collected(container, through)
	if lost && through.After(b.lostThrough) {
		b.lostThrough = through
	}
}

// Stats returns the box's counters.
func (r *ExecTraceRecorder) Stats(container string) ExecTraceStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.boxes[container]; b != nil {
		return b.stats
	}
	return ExecTraceStats{}
}

// isHookExec reports whether the record is the managed hook binary started as
// a hook, which is how the drop-in makes the agent's client start it.
func isHookExec(rec ExecEventRecord) bool {
	a := rec.Event.Argv
	return rec.Event.Filename == guardraildropin.HookBinaryPath && len(a) >= 3 && a[1] == "guardrail" && a[2] == "hook"
}

// observe follows one exec and, within the box's bounds, keeps it to be filed.
// The correlation is only ever touched under r.mu and for a box in r.boxes,
// so a box that left the mode leaves nothing behind there.
func (r *ExecTraceRecorder) observe(rec ExecEventRecord) {
	r.intakeMu.Lock()
	if rec.At.After(r.intakeLow) {
		r.intakeLow = rec.At
	}
	r.intakeMu.Unlock()
	// Runs after r.mu is released: the record is then kept or noted.
	defer r.intakeDone()
	// The stamp bounds the exec'd process's start, give or take the clock
	// skew the kill path allows for it.
	bound := rec.StartBound
	if bound != 0 {
		bound += execStampSlackTicks
	}
	var start uint64
	if r.parents != nil {
		_, start, _ = r.parents.Parent(rec.Event.HostPID) // 0 when it is already gone
		if bound != 0 && start > bound {
			start = 0 // a later holder of the pid: the exec'd process started before the stamp
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boxes[rec.Container]
	if b == nil {
		return // left the mode since it was queued
	}
	lin := r.corr.Exec(correlate.Exec{
		Container: rec.Container, At: rec.At, PID: rec.Event.HostPID, PPID: rec.Event.PPID, Start: start,
		StartBound: bound, Hook: isHookExec(rec), Entry: rec.Event.HostEntryPID,
	})
	// What the correlator keeps of the process's start, an earlier exec of it
	// included, so that a re-exec with no stamp still keeps a bound.
	if s, bd, ok := r.corr.Started(rec.Container, rec.Event.HostPID); ok {
		b.execOpener(rec.Event.HostPID, s, bd, rec.At, lin)
	} else {
		b.execOpener(rec.Event.HostPID, start, bound, rec.At, lin)
	}
	if isHookExec(rec) {
		r.clientReread(b, rec)
	}
	if rec.At.Sub(b.window) >= time.Minute {
		b.window, b.agentRows, b.otherRows = rec.At, 0, 0
	}
	rows, limit := &b.otherRows, execTraceOtherPerMinute
	if lin.Tie == correlate.TieAgent {
		rows, limit = &b.agentRows, execTraceAgentPerMinute
	}
	switch {
	case *rows >= limit:
		b.stats.OverRate++
		b.gap = true
		r.noteLoss(rec.Container, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processSource, 1, rec.At, rec.At)
		return
	case len(b.pending) >= r.maxPending:
		b.stats.Overflow++
		b.gap = true
		r.noteLoss(rec.Container, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, processSource, 1, rec.At, rec.At)
		return
	}
	*rows++
	r.seq++
	b.pending = append(b.pending, pendingExec{rec: rec, start: start, seq: r.seq, lin: lin, incomplete: b.gap})
	b.gap = false
}

// clientReread replaces a lineage taken at the client's opens while the client
// could not be told from a reused pid (#4412), once a later hook has read it.
// It holds from this hook on. The caller holds r.mu.
func (r *ExecTraceRecorder) clientReread(b *execTraceBox, rec ExecEventRecord) {
	if r.parents == nil {
		return
	}
	pid := rec.Event.PPID
	_, start, ok := r.parents.Parent(pid)
	if !ok {
		return
	}
	if prior, taken := b.openLineageAt(pid, start, rec.At); !taken || prior.Tie == correlate.TieAgent {
		return
	}
	if lin := r.corr.LineageOf(rec.Container, pid, start); lin.Tie == correlate.TieAgent {
		b.execOpener(pid, start, 0, rec.At, lin)
	}
}

// drain follows every queued record.
func (r *ExecTraceRecorder) drain() {
	for {
		select {
		case rec := <-r.queue:
			r.observe(rec)
		default:
			return
		}
	}
}

// settleLocked resolves the box's waiting events whose hook rows were
// collected, or that waited long enough, or all of them, and moves them to
// the outbox. Callers hold r.mu.
func (r *ExecTraceRecorder) settleLocked(name string, b *execTraceBox, now time.Time, all bool) {
	n := 0
	for ; n < len(b.pending); n++ {
		p := b.pending[n]
		covered := r.corr.Covered(name, p.rec.At)
		if !covered && !all && now.Sub(p.rec.At) < execTraceMaxHold {
			break // events are in time order: the rest are not covered either
		}
		v, noPrompt := r.verdictLocked(name, b, p.lin, p.rec.At)
		if noPrompt {
			p.incomplete = true
			b.stats.NoPrompt++
		}
		r.outbox = append(r.outbox, execTraceEvent(p, v))
		b.stats.Stored++
	}
	b.pending = append([]pendingExec(nil), b.pending[n:]...)
	if b.stats.OverRate != b.logged.OverRate || b.stats.Overflow != b.logged.Overflow {
		log.Printf("[exec-trace] %q: %d execs over the per-minute bound and %d over the waiting bound were not filed (totals); its trace is incomplete",
			name, b.stats.OverRate, b.stats.Overflow)
		b.logged = b.stats
	}
}

// verdictLocked resolves an event at time at from a process with lineage lin.
// noPrompt: the box's hook rows up to at were not collected, or rows of that
// time are known to be missing, so which prompt was open cannot be told. The
// verdict then has no prompt, and keeps the session only because the box runs
// one. Callers hold r.mu.
func (r *ExecTraceRecorder) verdictLocked(name string, b *execTraceBox, lin correlate.Lineage, at time.Time) (v correlate.Verdict, noPrompt bool) {
	v = r.corr.Resolve(name, lin, at)
	lossy := !at.After(b.lostThrough) || (!lin.Anchor.IsZero() && !lin.Anchor.After(b.lostThrough))
	if r.corr.Covered(name, at) && !lossy {
		return v, false
	}
	v.PromptID = ""
	if v.Attribution == pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		v.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED
	}
	return v, true
}

// AttributeOpen ties a closed file-open record to the session and prompt of
// the process that opened it, for a box this recorder follows; it reports
// false, and leaves the record alone, for any other box. The record must name
// its process by pid and start ticks.
//
// A record closes a merge window after its first open, by which time the
// box's hook rows of that moment have normally been collected, so it is not
// held: where they have not, it gets no prompt and is marked incomplete. The
// lineage is the one NoteOpen took for the process at the record's first
// open; only where none was taken is it looked up now. Either way, an open
// made before the program start its lineage is anchored at is BOX_INFERRED.
// A box that left the mode is still answered for during execTraceLeaveGrace,
// but only for records whose first open came before it left: an open made
// after that is not one the mode licenses a session on.
func (r *ExecTraceRecorder) AttributeOpen(ev *pb.TraceEvent) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := ev.GetContainerName()
	pid, start, at := ev.GetProcess().GetHostPid(), ev.GetProcess().GetStartTicks(), ev.GetOccurredAt().AsTime()
	b := r.boxes[name]
	if b == nil {
		if b = r.leaving[name]; b != nil && !at.Before(b.left) {
			return false
		}
	}
	if b == nil {
		return false
	}
	lin, ok := b.openLineageAt(pid, start, at)
	if !ok {
		lin = r.corr.LineageOf(name, pid, start)
	}
	if !lin.Anchor.IsZero() && lin.Anchor.After(at) {
		// The chain was anchored by a program start after the open (a child
		// forked in one prompt that first exec'd in a later one, looked up only
		// once that exec was followed): that anchor's prompt is not the open's,
		// so the open is BOX_INFERRED.
		lin = correlate.Lineage{Tie: correlate.TieUnknown}
	}
	v, noPrompt := r.verdictLocked(name, b, lin, at)
	ev.SessionId, ev.PromptId, ev.Attribution, ev.IdentitySource = v.SessionID, v.PromptID, v.Attribution, v.IdentitySource
	ev.Incomplete = ev.Incomplete || noPrompt
	return true
}

// execOpener updates the open-time lineages of a process whose lineage is lin
// from at on, normally because it started a program then. A lineage taken at an open from at on was
// taken before this exec was followed, so it is replaced. bound is an upper
// bound for start, 0 when not known: a lineage of a later holder of the pid is
// kept.
func (b *execTraceBox) execOpener(pid uint32, start, bound uint64, at time.Time, lin correlate.Lineage) {
	ls, ok := b.opens[pid]
	if !ok {
		return // it has not opened a watched file: its opens look it up afresh
	}
	kept := ls[:0]
	var last time.Time
	for _, l := range ls {
		if l.names(start, bound) && !l.at.Before(at) {
			if l.lastOpen.After(last) {
				last = l.lastOpen
			}
			continue
		}
		kept = append(kept, l)
	}
	if last.IsZero() {
		last = at
	}
	b.opens[pid] = append(kept, openLineage{start: start, bound: bound, at: at, lin: lin, lastOpen: last})
}

// NoteOpen takes the lineage of the process that made one watched open, for
// a box this recorder follows, so that its record is attributed with the
// lineage the process had then and not the one it has when the record
// closes. Only the first open of a process is looked up; its later lineages
// come from the programs it starts. The record must name its process by pid
// and start ticks. ev is not modified.
func (r *ExecTraceRecorder) NoteOpen(ev *pb.TraceEvent) {
	pid, start := ev.GetProcess().GetHostPid(), ev.GetProcess().GetStartTicks()
	at := ev.GetOccurredAt().AsTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	name := ev.GetContainerName()
	b := r.boxes[name]
	if b == nil {
		return
	}
	ls := b.opens[pid]
	for i := len(ls) - 1; i >= 0; i-- {
		if ls[i].start == start {
			if at.After(ls[i].lastOpen) {
				ls[i].lastOpen = at
			}
			return
		}
	}
	if b.opens == nil {
		b.opens = map[uint32][]openLineage{}
	}
	if _, ok := b.opens[pid]; !ok && len(b.opens) >= execTraceMaxOpeners {
		return // looked up when its record closes
	}
	lin := r.corr.LineageOf(name, pid, start)
	b.opens[pid] = append(ls, openLineage{start: start, at: at, lin: lin, lastOpen: at})
}

// openLineageAt is the lineage the process had at at, if it was taken.
func (b *execTraceBox) openLineageAt(pid uint32, start uint64, at time.Time) (correlate.Lineage, bool) {
	var best *openLineage
	for i, l := range b.opens[pid] {
		if !l.names(start, 0) || l.at.After(at) {
			continue
		}
		if best == nil || !l.at.Before(best.at) {
			best = &b.opens[pid][i]
		}
	}
	if best == nil {
		return correlate.Lineage{}, false
	}
	return best.lin, true
}

func validText(s string) string { return strings.ToValidUTF8(s, "�") }

// execTraceEvent builds the event to store. The box and the tenant are the
// exec watcher's, from the daemon's own table. Text from the kernel record is
// made valid UTF-8, which the store's encoding needs; masking is the store's.
func execTraceEvent(p pendingExec, v correlate.Verdict) *pb.TraceEvent {
	ev := p.rec.Event
	argv := make([]string, len(ev.Argv))
	for i, a := range ev.Argv {
		argv[i] = validText(a)
	}
	return &pb.TraceEvent{
		// The sequence number keeps two execs of one process in one clock
		// reading apart.
		EventId:        fmt.Sprintf("exec-%d-%d-%d", p.rec.At.UnixNano(), ev.HostPID, p.seq),
		ContainerName:  p.rec.Container,
		TenantId:       p.rec.TenantID,
		SessionId:      v.SessionID,
		PromptId:       v.PromptID,
		Process:        &pb.TraceProcess{HostPid: ev.HostPID, HostPpid: ev.PPID, StartTicks: p.start, Comm: validText(ev.Comm)},
		CgroupId:       ev.CgroupID,
		Source:         pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Type:           pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
		Attribution:    v.Attribution,
		IdentitySource: v.IdentitySource,
		OccurredAt:     timestamppb.New(p.rec.At),
		Path:           validText(ev.Filename),
		Argv:           argv,
		Incomplete:     p.incomplete,
	}
}

// flush settles every box and writes the outbox. final settles everything, as
// on shutdown.
func (r *ExecTraceRecorder) flush(ctx context.Context, final bool) {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	missed := r.queueDropped.Load()
	if r.ringLost != nil {
		missed += uint64(max(r.ringLost(), 0)) // #nosec G115 -- not negative
	}
	now := r.now()
	r.mu.Lock()
	if missed != r.missed {
		log.Printf("[exec-trace] %d exec records were dropped before they could be followed (total); the traces of one-session boxes are incomplete", missed)
		r.missed = missed
		for _, b := range r.boxes {
			b.gap = true
		}
	}
	for name, b := range r.boxes {
		r.settleLocked(name, b, now, final)
	}
	r.forgetLeftLocked(now)
	out := r.outbox
	r.outbox, r.sending = nil, out
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.sending = nil
		r.mu.Unlock()
	}()

	for len(out) > 0 {
		n := min(execTraceInsertBatch, len(out))
		sctx, cancel := context.WithTimeout(ctx, workspaceStoreTimeout)
		err := r.sink.Insert(sctx, out[:n])
		cancel()
		if err != nil {
			r.keep(out, err)
			return
		}
		out = out[n:]
	}
}

// keep puts unsent events back at the front of the outbox, within its bound.
func (r *ExecTraceRecorder) keep(unsent []*pb.TraceEvent, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outbox = append(unsent, r.outbox...)
	if over := len(r.outbox) - execTraceOutboxMax; over > 0 {
		noteDropped(r.noteLoss, r.outbox[:over])
		r.outbox = r.outbox[over:]
		r.outboxDropped += uint64(over)
		log.Printf("[exec-trace] trace store failing: dropped %d exec events (%d in total)", over, r.outboxDropped)
	}
	log.Printf("[exec-trace] store %d exec events: %v (retrying)", len(r.outbox), err)
}

// intakeDone is one offered record followed, or dropped and noted.
func (r *ExecTraceRecorder) intakeDone() {
	r.intakeMu.Lock()
	if r.intake > 0 {
		r.intake--
	}
	r.intakeMu.Unlock()
}

// heldSince is the time of the oldest record the recorder still holds and
// may yet drop (queued, waiting for hook rows, or not stored yet); held is
// false when it holds none. A loss it notes later is never dated before it.
func (r *ExecTraceRecorder) heldSince() (oldest time.Time, held bool) {
	consider := func(t time.Time) {
		if !held || t.Before(oldest) {
			oldest, held = t, true
		}
	}
	// The intake first: a record that leaves it is already kept below.
	r.intakeMu.Lock()
	if r.intake > 0 {
		consider(r.intakeLow)
	}
	r.intakeMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.boxes {
		for _, p := range b.pending {
			consider(p.rec.At)
		}
	}
	for _, evs := range [][]*pb.TraceEvent{r.outbox, r.sending} {
		for _, ev := range evs {
			consider(ev.GetOccurredAt().AsTime())
		}
	}
	return oldest, held
}

// Start follows queued records and flushes on a timer until ctx is done or
// Stop is called, then files what is left.
func (r *ExecTraceRecorder) Start(ctx context.Context) {
	go func() {
		defer close(r.done)
		tick := time.NewTicker(execTraceFlushInterval)
		defer tick.Stop()
		for {
			select {
			case rec := <-r.queue:
				r.observe(rec)
			case <-tick.C:
				r.flush(ctx, false)
			case <-ctx.Done():
				r.drain()
				r.flush(context.Background(), true)
				return
			case <-r.stopCh:
				r.drain()
				r.flush(context.Background(), true)
				return
			}
		}
	}()
}

// Stop ends the loop and waits for the last flush.
func (r *ExecTraceRecorder) Stop() {
	r.stopOnce.Do(func() { close(r.stopCh) })
	<-r.done
}

// noteDropped notes events a retry bound dropped while the store kept
// failing, per box and source, over the periods they covered.
func noteDropped(note func(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time), dropped []*pb.TraceEvent) {
	type key struct {
		box string
		src pb.TraceCoverageSource
	}
	type span struct {
		n        uint64
		from, to time.Time
	}
	spans := map[key]*span{}
	var order []key
	for _, ev := range dropped {
		from := ev.GetOccurredAt().AsTime()
		to := from
		if ev.GetLastSeenAt() != nil && ev.GetLastSeenAt().AsTime().After(to) {
			to = ev.GetLastSeenAt().AsTime()
		}
		k := key{ev.GetContainerName(), trace.SourceOf(ev.GetType())}
		sp := spans[k]
		if sp == nil {
			sp = &span{from: from, to: to}
			spans[k] = sp
			order = append(order, k)
		}
		sp.n++
		if from.Before(sp.from) {
			sp.from = from
		}
		if to.After(sp.to) {
			sp.to = to
		}
	}
	for _, k := range order {
		sp := spans[k]
		note(k.box, pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING, []pb.TraceCoverageSource{k.src}, sp.n, sp.from, sp.to)
	}
}
