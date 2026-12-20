package trace

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The monitor (#4385) records the daemon's own gaps in observation as
// TraceGaps, so a trace's coverage can name them:
//
//   - While the daemon is down nothing in the kernel is observed. Each run
//     leaves a heartbeat on its host's row; the next run records the time
//     from the last heartbeat (or the clean stop) to its own start as a host
//     gap, DAEMON_STOPPED or DAEMON_CRASHED. Hook rows are spooled in the box
//     and collected later, so an outage is a gap in process and file events
//     only.
//   - The kernel rings count what they drop, host-wide. Each tick the monitor
//     reads the counters and records any increase as a host gap over the
//     time since the last tick, with the count: at the scope it is measured,
//     never divided among boxes or prompts. Consecutive lossy ticks extend
//     one gap.
//   - The daemon's own bounded queues drop records of a known box (the exec
//     recorder's rate and queue bounds, a retry buffer while the store
//     fails). Those are noted in BoxLosses as they happen and stored each
//     tick as box gaps with the count.
//
// A gap waiting to be stored is never dropped: past monitorMaxPending the
// oldest two are merged into one that covers both.

const (
	// MonitorInterval is how often the monitor beats and reads counters, and
	// so the most a crash gap can start before the crash.
	MonitorInterval = 30 * time.Second
	// monitorMaxPending bounds the gaps kept while the store is failing; past
	// it gaps are merged.
	monitorMaxPending = 256
	monitorTimeout    = 10 * time.Second
)

// outageSources are what a daemon outage takes from a trace.
var outageSources = []pb.TraceCoverageSource{
	pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS,
	pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE,
}

// MonitorStore is what the monitor writes to.
type MonitorStore interface {
	RecordGap(ctx context.Context, g *pb.TraceGap) error
	// StartMonitorRun replaces the previous run's record and stores the gap
	// outage builds from it as one write: both or neither.
	StartMonitorRun(ctx context.Context, host, run string, now time.Time, outage func(prev MonitorRun) *pb.TraceGap) error
	MonitorAlive(ctx context.Context, host, run string, now time.Time) error
	StopMonitorRun(ctx context.Context, host, run string, now time.Time) error
}

// LossCounter is a host-wide count of records lost, since its source loaded.
type LossCounter struct {
	// Name is stable across runs; it is part of the gap ids.
	Name    string
	Reason  pb.TraceGapReason
	Sources []pb.TraceCoverageSource
	Read    func() (uint64, error)
}

type counterState struct {
	last   uint64
	streak *pb.TraceGap // the gap the previous tick extended, if it was lossy
}

// Monitor records the daemon's observation gaps.
type Monitor struct {
	store    MonitorStore
	host     string
	run      string
	counters []LossCounter
	losses   *BoxLosses
	backlogs []Backlog
	now      func() time.Time

	mu      sync.Mutex
	begun   bool
	lastAt  time.Time
	seq     uint64
	state   []counterState
	pending map[string]*pb.TraceGap
	order   []string // pending ids, oldest first
	// stored holds a counter streak as last stored, by id, while the streak
	// may still be queued again under that id: a merge then takes only what
	// was added since, so the stored part is not counted twice.
	stored map[string]*pb.TraceGap
}

// NewMonitor returns a monitor for one daemon run on host.
func NewMonitor(store MonitorStore, host, run string, counters []LossCounter) *Monitor {
	return &Monitor{store: store, host: host, run: run, counters: counters, losses: newBoxLosses(), now: time.Now,
		state: make([]counterState, len(counters)), pending: map[string]*pb.TraceGap{}, stored: map[string]*pb.TraceGap{}}
}

// BoxLosses is where the daemon notes the records it dropped for a box; the
// monitor stores them as box gaps on its next tick.
func (m *Monitor) BoxLosses() *BoxLosses { return m.losses }

// Backlog reports the time of the oldest record a producer still holds and
// may yet drop; ok is false when it holds none.
type Backlog func() (oldest time.Time, ok bool)

// AddBacklog makes the monitor's beat wait for b's held records: a record
// still held may yet be dropped, and its loss is noted at the record's own
// time, so the beat never passes it. Call it before Run.
func (m *Monitor) AddBacklog(b Backlog) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.backlogs = append(m.backlogs, b)
}

// holdsRecordsLocked reports whether any producer still holds a record,
// whatever its time.
func (m *Monitor) holdsRecordsLocked() bool {
	for _, b := range m.backlogs {
		if _, ok := b(); ok {
			return true
		}
	}
	return false
}

// heldThroughLocked is the latest time the beat may say: now, or just before
// the oldest record a producer still holds. It is read before the ledger is
// taken, so a held record dropped later is noted after it. Strictly before:
// coverage reads a window ending at the beat as complete, and a gap at the
// record's time would touch that end. By a microsecond, the store's
// timestamp precision, so storing it cannot round it up to the record.
func (m *Monitor) heldThroughLocked(now time.Time) time.Time {
	through := now
	for _, b := range m.backlogs {
		if t, ok := b(); ok {
			if t = t.Add(-time.Microsecond); t.Before(through) {
				through = t
			}
		}
	}
	return through
}

// addBoxLossesLocked queues the noted box losses as gaps. A box gap's id
// names the box and reason, never the host or the run: box gaps are shown to
// the box's tenant as stored.
func (m *Monitor) addBoxLossesLocked(losses []*boxLoss) {
	for _, e := range losses {
		m.seq++
		n := e.count
		g := &pb.TraceGap{
			Sources: e.sources, Reason: e.key.reason, LostCount: &n,
			StartedAt: timestamppb.New(e.first), EndedAt: timestamppb.New(e.last),
		}
		if e.key.box == "" {
			g.GapId = fmt.Sprintf("%s/%s/box-loss/%s/%d", m.host, m.run, reasonSlug(e.key.reason), m.seq)
			g.Scope = pb.TraceGapScope_TRACE_GAP_SCOPE_HOST
		} else {
			g.GapId = fmt.Sprintf("%s/daemon-%s/%d-%d", e.key.box, reasonSlug(e.key.reason), e.first.UnixNano(), m.seq)
			g.Scope, g.ContainerName = pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, e.key.box
		}
		m.addLocked(g)
	}
}

// Tick records counter increases since the last tick, stores the gaps still
// pending, and then beats. The beat says every loss up to it is stored, so
// it is held while any gap is pending, and it never passes a record a
// producer still holds (AddBacklog): coverage judges nothing complete past
// it, and a crash is dated from it. The first successful tick also records
// the outage before this run.
func (m *Monitor) Tick(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tickLocked(ctx)
}

func (m *Monitor) tickLocked(ctx context.Context) {
	now := m.now()
	through := m.heldThroughLocked(now)
	beat := m.begun
	if !m.begun {
		m.beginLocked(ctx, through)
	}
	from := m.lastAt
	if from.IsZero() {
		from = now
	}
	for i, c := range m.counters {
		m.readLocked(i, c, from, now)
	}
	m.addBoxLossesLocked(m.losses.take(false))
	m.lastAt = now
	m.flushLocked(ctx)
	if !beat || len(m.order) > 0 {
		return
	}
	if err := m.store.MonitorAlive(ctx, m.host, m.run, through); err != nil {
		log.Printf("[trace-monitor] heartbeat: %v (a crash now would be dated from the last beat)", err)
	}
}

func (m *Monitor) beginLocked(ctx context.Context, now time.Time) {
	err := m.store.StartMonitorRun(ctx, m.host, m.run, now, func(prev MonitorRun) *pb.TraceGap {
		if !now.After(prev.AliveAt) {
			return nil
		}
		reason := pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_CRASHED
		if prev.Stopped {
			reason = pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_STOPPED
		}
		return &pb.TraceGap{
			GapId: fmt.Sprintf("%s/%s/outage", m.host, prev.RunID), Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
			Sources: outageSources, Reason: reason,
			StartedAt: timestamppb.New(prev.AliveAt), EndedAt: timestamppb.New(now),
		}
	})
	if err != nil {
		log.Printf("[trace-monitor] record run start: %v (retrying next tick)", err)
		return
	}
	m.begun = true
}

// readLocked records counter i's increase over [from, now]. A counter that
// went down was reloaded: its whole value is new loss. One that cannot be read
// is a gap with no count.
func (m *Monitor) readLocked(i int, c LossCounter, from, now time.Time) {
	st := &m.state[i]
	v, err := c.Read()
	reason := c.Reason
	var lost uint64
	switch {
	case err != nil:
		reason = pb.TraceGapReason_TRACE_GAP_REASON_COUNTER_UNREADABLE
	case v >= st.last:
		lost, st.last = v-st.last, v
	default:
		lost, st.last = v, v
	}
	if err == nil && lost == 0 {
		m.endStreakLocked(st)
		return
	}
	if g := st.streak; g != nil && g.GetReason() == reason {
		// Never moved back (a wall clock step): the store refuses an
		// earlier end, and the stored copy kept for merges must match it.
		if now.After(g.GetEndedAt().AsTime()) {
			g.EndedAt = timestamppb.New(now)
		}
		if err == nil {
			n := g.GetLostCount() + lost
			g.LostCount = &n
		}
		m.addLocked(g)
		return
	}
	m.seq++
	g := &pb.TraceGap{
		GapId: fmt.Sprintf("%s/%s/%s/%d", m.host, m.run, c.Name, m.seq), Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
		Sources: c.Sources, Reason: reason, StartedAt: timestamppb.New(from), EndedAt: timestamppb.New(now),
	}
	if err == nil {
		g.LostCount = &lost
	} else {
		log.Printf("[trace-monitor] read %s: %v (recorded as a gap)", c.Name, err)
	}
	m.endStreakLocked(st)
	st.streak = g
	m.addLocked(g)
}

// endStreakLocked ends st's streak. Its stored version is kept only while
// the streak's last version is still queued (a merge may yet take it).
func (m *Monitor) endStreakLocked(st *counterState) {
	if g := st.streak; g != nil {
		if _, queued := m.pending[g.GetGapId()]; !queued {
			delete(m.stored, g.GetGapId())
		}
	}
	st.streak = nil
}

func (m *Monitor) isStreakLocked(g *pb.TraceGap) bool {
	for i := range m.state {
		if m.state[i].streak == g {
			return true
		}
	}
	return false
}

// addLocked queues g (a newer version of a queued gap replaces it). Past the
// bound the oldest two are merged into one, so memory stays bounded while the
// store is down and no loss leaves the record.
func (m *Monitor) addLocked(g *pb.TraceGap) {
	if _, ok := m.pending[g.GetGapId()]; !ok {
		m.order = append(m.order, g.GetGapId())
	}
	m.pending[g.GetGapId()] = g
	for len(m.order) > monitorMaxPending {
		a, b := m.pending[m.order[0]], m.pending[m.order[1]]
		m.seq++
		merged := mergeGaps(m.unstoredLocked(a), m.unstoredLocked(b), fmt.Sprintf("%s/%s/merged/%d", m.host, m.run, m.seq))
		log.Printf("[trace-monitor] trace store failing: gaps %s and %s merged into %s", a.GetGapId(), b.GetGapId(), merged.GetGapId())
		delete(m.pending, m.order[0])
		delete(m.pending, m.order[1])
		delete(m.stored, m.order[0])
		delete(m.stored, m.order[1])
		// A counter's streak must not extend a gap that is no longer queued:
		// its next loss starts a new gap.
		for i := range m.state {
			if s := m.state[i].streak; s == a || s == b {
				m.state[i].streak = nil
			}
		}
		m.pending[merged.GetGapId()] = merged
		m.order = append([]string{merged.GetGapId()}, m.order[2:]...)
	}
}

// unstoredLocked is the part of pending gap g not stored yet. Only a counter
// streak is queued again after it was stored (with a later end and a larger
// count); the store keeps that stored version under its id, so the rest
// starts where it ended and counts only what was added since.
func (m *Monitor) unstoredLocked(g *pb.TraceGap) *pb.TraceGap {
	prev := m.stored[g.GetGapId()]
	if prev == nil {
		return g
	}
	rest := proto.Clone(g).(*pb.TraceGap)
	rest.StartedAt = prev.GetEndedAt()
	if g.LostCount != nil && prev.LostCount != nil {
		n := g.GetLostCount() - prev.GetLostCount()
		rest.LostCount = &n
	}
	return rest
}

// mergeGaps is one gap covering a and b: their whole period and every
// source, at box scope only when both are of the same box, with a count only
// when both have one. It gets a new id: the store keys a gap's period and
// scope by its id when first stored, so an old id cannot be widened.
func mergeGaps(a, b *pb.TraceGap, id string) *pb.TraceGap {
	out := &pb.TraceGap{
		GapId: id, Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
		Sources:   unionSources(a.GetSources(), b.GetSources()),
		Reason:    pb.TraceGapReason_TRACE_GAP_REASON_MERGED,
		StartedAt: a.GetStartedAt(), EndedAt: a.GetEndedAt(),
		StartUnknown: a.GetStartUnknown() || b.GetStartUnknown(),
	}
	if b.GetStartedAt().AsTime().Before(out.GetStartedAt().AsTime()) {
		out.StartedAt = b.GetStartedAt()
	}
	if b.GetEndedAt().AsTime().After(out.GetEndedAt().AsTime()) {
		out.EndedAt = b.GetEndedAt()
	}
	if a.GetScope() == pb.TraceGapScope_TRACE_GAP_SCOPE_BOX && b.GetScope() == pb.TraceGapScope_TRACE_GAP_SCOPE_BOX &&
		a.GetContainerName() == b.GetContainerName() {
		out.Scope, out.ContainerName = pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, a.GetContainerName()
		out.GapId = fmt.Sprintf("%s/merged/%d-%s", a.GetContainerName(), out.GetStartedAt().AsTime().UnixNano(), id[strings.LastIndexByte(id, '/')+1:])
	}
	if a.LostCount != nil && b.LostCount != nil {
		n := a.GetLostCount() + b.GetLostCount()
		out.LostCount = &n
	}
	return out
}

func (m *Monitor) flushLocked(ctx context.Context) {
	for len(m.order) > 0 {
		id := m.order[0]
		g := m.pending[id]
		if err := m.store.RecordGap(ctx, g); err != nil {
			log.Printf("[trace-monitor] record gap %s: %v (retrying next tick)", id, err)
			return
		}
		delete(m.stored, id)
		if m.isStreakLocked(g) {
			m.stored[id] = proto.Clone(g).(*pb.TraceGap)
		}
		delete(m.pending, id)
		m.order = m.order[1:]
	}
}

// Stop takes a last reading and records a clean stop, unless gaps are still
// pending or a producer still holds records it could not store: the next
// start then reports a crash from the last beat, which covers them.
func (m *Monitor) Stop(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tickLocked(ctx)
	// Losses noted since the tick are taken, and later ones refused (their
	// callers log them), in one step: none is noted and never stored.
	m.addBoxLossesLocked(m.losses.take(true))
	m.flushLocked(ctx)
	if !m.begun {
		return
	}
	if len(m.order) > 0 {
		log.Printf("[trace-monitor] %d gaps not stored at stop (the next start will report a crash from the last beat)", len(m.order))
		return
	}
	if m.holdsRecordsLocked() {
		log.Printf("[trace-monitor] records still held at stop were not stored (the next start will report a crash from the last beat)")
		return
	}
	if err := m.store.StopMonitorRun(ctx, m.host, m.run, m.now()); err != nil {
		log.Printf("[trace-monitor] record clean stop: %v (the next start will report a crash)", err)
	}
}

// Run ticks every MonitorInterval until ctx is done, then stops cleanly.
func (m *Monitor) Run(ctx context.Context) {
	tick := func(parent context.Context) {
		c, cancel := context.WithTimeout(parent, monitorTimeout)
		defer cancel()
		m.Tick(c)
	}
	tick(ctx)
	t := time.NewTicker(MonitorInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			tick(ctx)
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), monitorTimeout)
			m.Stop(c)
			cancel()
			return
		}
	}
}
