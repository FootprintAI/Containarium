package trace

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeMonitorStore keeps gaps by id, as the store's upsert does.
type fakeMonitorStore struct {
	prev    *MonitorRun
	gaps    map[string]*pb.TraceGap
	failGap bool
	alive   []time.Time
	stopped bool
}

func (f *fakeMonitorStore) RecordGap(_ context.Context, g *pb.TraceGap) error {
	if f.failGap {
		return errors.New("store down")
	}
	f.gaps[g.GetGapId()] = proto.Clone(g).(*pb.TraceGap)
	return nil
}
func (f *fakeMonitorStore) StartMonitorRun(_ context.Context, _, _ string, _ time.Time) (*MonitorRun, error) {
	return f.prev, nil
}
func (f *fakeMonitorStore) MonitorAlive(_ context.Context, _, _ string, now time.Time) error {
	f.alive = append(f.alive, now)
	return nil
}
func (f *fakeMonitorStore) StopMonitorRun(context.Context, string, string, time.Time) error {
	f.stopped = true
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestMonitor(st *fakeMonitorStore, counters ...LossCounter) (*Monitor, *clock) {
	c := &clock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	m := NewMonitor(st, "host-a", "run-2", counters)
	m.now = c.now
	return m, c
}

func TestMonitor_OutageBeforeThisRun(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		prev   *MonitorRun
		reason pb.TraceGapReason
	}{
		{"crash: dated from the last heartbeat", &MonitorRun{RunID: "run-1", AliveAt: t0}, pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_CRASHED},
		{"clean stop", &MonitorRun{RunID: "run-1", AliveAt: t0, Stopped: true}, pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_STOPPED},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeMonitorStore{prev: tc.prev, gaps: map[string]*pb.TraceGap{}}
			m, c := newTestMonitor(st)
			m.Tick(context.Background())
			g := st.gaps["host-a/run-1/outage"]
			if g == nil {
				t.Fatalf("no outage gap; gaps = %v", st.gaps)
			}
			if g.GetReason() != tc.reason || g.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_HOST {
				t.Errorf("gap = %v %v, want %v host", g.GetReason(), g.GetScope(), tc.reason)
			}
			if !g.GetStartedAt().AsTime().Equal(t0) || !g.GetEndedAt().AsTime().Equal(c.t) {
				t.Errorf("gap period = %v..%v, want %v..%v", g.GetStartedAt().AsTime(), g.GetEndedAt().AsTime(), t0, c.t)
			}
			if g.LostCount != nil {
				t.Errorf("an outage has no count; got %d", g.GetLostCount())
			}
		})
	}
	t.Run("first run ever: no gap", func(t *testing.T) {
		st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
		m, _ := newTestMonitor(st)
		m.Tick(context.Background())
		if len(st.gaps) != 0 {
			t.Errorf("gaps = %v, want none", st.gaps)
		}
	})
}

func TestMonitor_RingOverflowAtHostScope(t *testing.T) {
	var lost uint64
	var readErr error
	ring := LossCounter{Name: "exec-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
		Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS},
		Read:    func() (uint64, error) { return lost, readErr }}
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st, ring)
	ctx := context.Background()
	t0 := c.t

	m.Tick(ctx) // nothing lost
	if len(st.gaps) != 0 {
		t.Fatalf("gaps after a clean tick = %v", st.gaps)
	}
	// Two lossy ticks in a row are one gap with the summed count.
	c.t, lost = t0.Add(30*time.Second), 5
	m.Tick(ctx)
	c.t, lost = t0.Add(60*time.Second), 8
	m.Tick(ctx)
	if len(st.gaps) != 1 {
		t.Fatalf("gaps = %d, want 1 extended gap: %v", len(st.gaps), st.gaps)
	}
	for _, g := range st.gaps {
		if g.GetLostCount() != 8 || g.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_HOST || g.GetContainerName() != "" {
			t.Errorf("gap = %v, want 8 lost at host scope with no box", g)
		}
		if !g.GetStartedAt().AsTime().Equal(t0) || !g.GetEndedAt().AsTime().Equal(t0.Add(60*time.Second)) {
			t.Errorf("gap period = %v..%v", g.GetStartedAt().AsTime(), g.GetEndedAt().AsTime())
		}
	}
	// A clean tick ends the streak; a reloaded counter (lower value) is new loss.
	c.t = t0.Add(90 * time.Second)
	m.Tick(ctx)
	c.t, lost = t0.Add(120*time.Second), 2
	m.Tick(ctx)
	if len(st.gaps) != 2 {
		t.Fatalf("gaps = %d, want 2", len(st.gaps))
	}
	// An unreadable counter is a gap with no count.
	c.t, readErr = t0.Add(150*time.Second), errors.New("map read failed")
	m.Tick(ctx)
	var unreadable int
	for _, g := range st.gaps {
		if g.GetReason() == pb.TraceGapReason_TRACE_GAP_REASON_COUNTER_UNREADABLE {
			unreadable++
			if g.LostCount != nil {
				t.Errorf("unreadable gap has a count %d", g.GetLostCount())
			}
		}
	}
	if unreadable != 1 {
		t.Errorf("unreadable gaps = %d, want 1", unreadable)
	}
}

func TestMonitor_KeepsGapsWhileStoreFails(t *testing.T) {
	var lost uint64
	ring := LossCounter{Name: "ws-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
		Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE},
		Read:    func() (uint64, error) { return lost, nil }}
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}, failGap: true}
	m, c := newTestMonitor(st, ring)
	ctx := context.Background()
	m.Tick(ctx)
	c.t, lost = c.t.Add(30*time.Second), 3
	m.Tick(ctx)
	st.failGap = false
	c.t = c.t.Add(30 * time.Second)
	m.Stop(ctx)
	if len(st.gaps) != 1 {
		t.Fatalf("gaps = %v, want the one kept while the store failed", st.gaps)
	}
	if !st.stopped {
		t.Error("Stop did not record a clean stop")
	}
}
