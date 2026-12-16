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
//     (Stats), logged, and the next event filed for the box is incomplete.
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

	enabled      atomic.Pointer[map[string]struct{}]
	queue        chan ExecEventRecord
	queueDropped atomic.Uint64

	mu     sync.Mutex
	boxes  map[string]*execTraceBox
	outbox []*pb.TraceEvent // resolved, not yet stored
	seq    uint64
	missed uint64 // ringLost + queueDropped when last looked at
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
		queue: make(chan ExecEventRecord, execTraceQueue), boxes: map[string]*execTraceBox{},
		stopCh: make(chan struct{}), done: make(chan struct{}),
	}
}

// SetTraceRecorder makes the watcher feed r. Call it before Start.
func (w *ExecWatcher) SetTraceRecorder(r *ExecTraceRecorder) {
	r.ringLost = w.Lost
	w.mu.Lock()
	w.trace = r
	w.mu.Unlock()
}

// SetBoxes says which boxes to follow: the running ones in one-session mode
// with the hook on. A box that left is forgotten; what it had waiting is
// filed as it stands.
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
	for name, b := range r.boxes {
		if _, ok := want[name]; !ok {
			r.settleLocked(name, b, r.now(), true)
			delete(r.boxes, name)
			r.corr.Forget(name)
		}
	}
	for name := range want {
		if r.boxes[name] == nil {
			r.boxes[name] = &execTraceBox{}
		}
	}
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
	select {
	case r.queue <- rec:
	default:
		r.queueDropped.Add(1)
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
	var start uint64
	if r.parents != nil {
		_, start, _ = r.parents.Parent(rec.Event.HostPID) // 0 when it is already gone
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boxes[rec.Container]
	if b == nil {
		return // left the mode since it was queued
	}
	lin := r.corr.Exec(correlate.Exec{
		Container: rec.Container, At: rec.At, PID: rec.Event.HostPID, PPID: rec.Event.PPID, Start: start, Hook: isHookExec(rec),
	})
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
		return
	case len(b.pending) >= r.maxPending:
		b.stats.Overflow++
		b.gap = true
		return
	}
	*rows++
	r.seq++
	b.pending = append(b.pending, pendingExec{rec: rec, start: start, seq: r.seq, lin: lin, incomplete: b.gap})
	b.gap = false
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
// lineage is looked up now, not when the file was opened. A process that has
// exited is known only if it was seen starting a program; one that was not
// (a forked child that never exec'd) is BOX_INFERRED, and so is an open made
// before the program start its lineage is anchored at.
func (r *ExecTraceRecorder) AttributeOpen(ev *pb.TraceEvent) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := ev.GetContainerName()
	b := r.boxes[name]
	if b == nil {
		return false
	}
	at := ev.GetOccurredAt().AsTime()
	lin := r.corr.LineageOf(name, ev.GetProcess().GetHostPid(), ev.GetProcess().GetStartTicks())
	if !lin.Anchor.IsZero() && lin.Anchor.After(at) {
		// The chain was anchored by a program start after the open (a child
		// forked in one prompt that first exec'd in a later one): that
		// anchor's prompt is not the open's, so the open is BOX_INFERRED.
		lin = correlate.Lineage{Tie: correlate.TieUnknown}
	}
	v, noPrompt := r.verdictLocked(name, b, lin, at)
	ev.SessionId, ev.PromptId, ev.Attribution, ev.IdentitySource = v.SessionID, v.PromptID, v.Attribution, v.IdentitySource
	ev.Incomplete = ev.Incomplete || noPrompt
	return true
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
	out := r.outbox
	r.outbox = nil
	r.mu.Unlock()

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
		r.outbox = r.outbox[over:]
		r.outboxDropped += uint64(over)
		log.Printf("[exec-trace] trace store failing: dropped %d exec events (%d in total)", over, r.outboxDropped)
	}
	log.Printf("[exec-trace] store %d exec events: %v (retrying)", len(r.outbox), err)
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
