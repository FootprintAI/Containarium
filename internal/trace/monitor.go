package trace

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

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

const (
	// MonitorInterval is how often the monitor beats and reads counters, and
	// so the most a crash gap can start before the crash.
	MonitorInterval = 30 * time.Second
	// monitorMaxPending bounds the gaps kept while the store is failing.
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
	now      func() time.Time

	mu      sync.Mutex
	begun   bool
	lastAt  time.Time
	seq     uint64
	state   []counterState
	pending map[string]*pb.TraceGap
	order   []string // pending ids, oldest first
}

// NewMonitor returns a monitor for one daemon run on host.
func NewMonitor(store MonitorStore, host, run string, counters []LossCounter) *Monitor {
	return &Monitor{store: store, host: host, run: run, counters: counters, now: time.Now,
		state: make([]counterState, len(counters)), pending: map[string]*pb.TraceGap{}}
}

// Tick records counter increases since the last tick, stores the gaps still
// pending, and then beats. The beat says every loss up to now is stored, so
// it is held while any gap is pending: coverage judges nothing complete past
// it, and a crash is dated from it. The first successful tick also records
// the outage before this run.
func (m *Monitor) Tick(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	beat := m.begun
	if !m.begun {
		m.beginLocked(ctx, now)
	}
	from := m.lastAt
	if from.IsZero() {
		from = now
	}
	for i, c := range m.counters {
		m.readLocked(i, c, from, now)
	}
	m.lastAt = now
	m.flushLocked(ctx)
	if !beat || len(m.order) > 0 {
		return
	}
	if err := m.store.MonitorAlive(ctx, m.host, m.run, now); err != nil {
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
		st.streak = nil
		return
	}
	if g := st.streak; g != nil && g.GetReason() == reason {
		g.EndedAt = timestamppb.New(now)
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
	st.streak = g
	m.addLocked(g)
}

// addLocked queues g (a newer version of a queued gap replaces it). Past the
// bound the oldest is dropped, loudly: memory stays bounded while the store
// is down.
func (m *Monitor) addLocked(g *pb.TraceGap) {
	if _, ok := m.pending[g.GetGapId()]; !ok {
		m.order = append(m.order, g.GetGapId())
	}
	m.pending[g.GetGapId()] = g
	for len(m.order) > monitorMaxPending {
		log.Printf("[trace-monitor] trace store failing: gap %s not recorded", m.order[0])
		delete(m.pending, m.order[0])
		m.order = m.order[1:]
	}
}

func (m *Monitor) flushLocked(ctx context.Context) {
	for len(m.order) > 0 {
		id := m.order[0]
		if err := m.store.RecordGap(ctx, m.pending[id]); err != nil {
			log.Printf("[trace-monitor] record gap %s: %v (retrying next tick)", id, err)
			return
		}
		delete(m.pending, id)
		m.order = m.order[1:]
	}
}

// Stop takes a last reading and records a clean stop, unless gaps are still
// pending: the next start then reports a crash from the last beat, which
// covers them.
func (m *Monitor) Stop(ctx context.Context) {
	m.Tick(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.begun {
		return
	}
	if len(m.order) > 0 {
		log.Printf("[trace-monitor] %d gaps not stored at stop (the next start will report a crash from the last beat)", len(m.order))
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
